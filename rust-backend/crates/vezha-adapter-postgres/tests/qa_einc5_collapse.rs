//! VEZHA-208 E-INC-5, QA attack tests (rulebook 701.4) on the collapse that now runs BEFORE the keying (F-2), in the
//! owner-run script and in the start-up block, on a real database. Database tier (`#[ignore]`d). On top of the
//! developer's `incident_one_open_schema.rs`:
//!
//! * a seeded, randomised table of 160 conditions (one to four open members each: a keyed one that is older, younger or
//!   in the middle of the keyless ones, Warning and Critical, repeats, acknowledgements, closed keyless rows beside)
//!   against an ORACLE written here as a model in Rust (never the statement under test), in BOTH forms, twice each,
//!   and the two forms byte-identical;
//! * the owner-run script restarted from EVERY statement boundary (an interrupted run leaves the state of one of
//!   them: each statement is atomic) ends in the state of an uninterrupted run;
//! * an INVALID index an interrupted `CREATE INDEX CONCURRENTLY` left is NOT repaired by running the owner-run script
//!   again; since E-INC-6 (N-2) the script ENDS with a failing check that names the remedy (it was a PIN: rc 0 and no
//!   word), while the start-up form repairs it.
//!
//! Nothing here waits or reads a duration; the clock is never part of an expectation (every instant is an absolute
//! timestamp written by the test).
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
    let name = format!("vezha_qa5_{}", Uuid::new_v4().simple());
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

/// The statements of the owner-run script when no open key is held twice (`common::psql_script_code`): the comment
/// lines gone, the retry passes skipped, split at `;`.
fn statements(script: &str) -> Vec<String> {
    common::psql_script_code(script)
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// The seeded table and its model
// ---------------------------------------------------------------------------

/// One open (or closed) incident of the table.
#[derive(Clone)]
struct Member {
    n: u32,
    cond: u32,
    keyed: bool,
    closed: bool,
    crit: bool,
    /// minutes before 2026-03-01: a larger number is OLDER
    age: i64,
    repeats: i32,
    threshold: i32,
    acked: bool,
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

fn rule(cond: u32) -> String {
    format!("e5000000-0000-4000-8000-{cond:012}")
}

fn key(cond: u32) -> String {
    format!("rule:{}:default", rule(cond))
}

fn uuid_of(n: u32) -> String {
    format!("e5e5e5e5-0000-4000-8000-{n:012x}")
}

fn server_of(cond: u32) -> String {
    format!("00000000-0000-0000-0000-e5e5{cond:08}")
}

/// `conditions` conditions with one to four open members each (a keyed one in half of them, anywhere in the age order),
/// and a closed keyless row beside one condition in five.
fn table(conditions: u32, seed: u64) -> Vec<Member> {
    let mut rng = Lcg(seed);
    let mut members = Vec::new();
    let mut n = 0;
    for cond in 0..conditions {
        let count = 1 + (rng.next() % 4) as u32;
        let keyed_at = rng
            .next()
            .is_multiple_of(2)
            .then(|| (rng.next() % u64::from(count)) as u32);
        // a shuffled order of the ages, so that the keyed one is anywhere in it
        let mut order: Vec<u32> = (0..count).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
        }
        for (j, rank) in order.iter().enumerate() {
            n += 1;
            members.push(Member {
                n,
                cond,
                keyed: keyed_at == Some(j as u32),
                closed: false,
                crit: rng.next() % 10 < 3,
                age: 1_000 + i64::from(*rank) * 1_000 + (rng.next() % 500) as i64,
                repeats: (rng.next() % 5) as i32,
                threshold: 60 + (rng.next() % 40) as i32,
                acked: rng.next() % 10 < 3,
            });
        }
        if rng.next().is_multiple_of(5) {
            n += 1;
            members.push(Member {
                n,
                cond,
                keyed: false,
                closed: true,
                crit: true,
                age: 90_000,
                repeats: 7,
                threshold: 99,
                acked: false,
            });
        }
    }
    members
}

fn insert_table(members: &[Member]) -> String {
    let mut sql = format!(
        "INSERT INTO app_users (id, email, password, name) VALUES ('{OWNER}', 'a@qa5.test', 'x', 'a'); \
         INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
         VALUES ('{CLUSTER}', '{OWNER}', 'c', 120);"
    );
    for m in members {
        let meta = format!(
            r#"{{"rule_id":"{}","dim_hash":"default","threshold":{},"note":"n{}"}}"#,
            rule(m.cond),
            m.threshold,
            m.n
        );
        let key = if m.keyed {
            format!("'{}'", key(m.cond))
        } else {
            "NULL".to_string()
        };
        let ended = if m.closed {
            format!(
                "TIMESTAMPTZ '2026-03-01 00:00:00+00' - interval '{} minutes' + interval '30 minutes'",
                m.age
            )
        } else {
            "NULL".to_string()
        };
        let ack = if m.acked {
            // an absolute instant, ordered by n, so that "the latest acknowledgement" is the largest n
            format!(
                "TIMESTAMPTZ '2026-01-01 00:00:00+00' + interval '{} minutes', '{OWNER}'",
                m.n
            )
        } else {
            "NULL, NULL".to_string()
        };
        sql.push_str(&format!(
            " INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, \
             ended_at, metadata_json, alert_key, repeat_count, acknowledged_at, acknowledged_by) \
             VALUES ('{}', '{CLUSTER}', '{}', 't{}', 'MetricAlert', '{}', false, \
             TIMESTAMPTZ '2026-03-01 00:00:00+00' - interval '{} minutes', {ended}, '{meta}', {key}, {}, {ack});",
            uuid_of(m.n),
            server_of(m.cond),
            m.n,
            if m.crit { "Critical" } else { "Warning" },
            m.age,
            m.repeats,
        ));
    }
    sql
}

/// The state of every incident as one line each: the last twelve digits of the id, key, counter, open, severity,
/// title, threshold, note, the minute offset of the acknowledgement (the writer's `n`), the `Superseded` and
/// `SeverityRaised` events, whether it has a last notice.
async fn state(conn: &mut AsyncPgConnection) -> String {
    text(
        conn,
        "SELECT string_agg(right(i.id::text, 12) || ' key=' || coalesce(right(i.alert_key, 20), '-') \
         || ' rep=' || i.repeat_count || ' open=' || (i.ended_at IS NULL)::text || ' sev=' || i.severity \
         || ' title=' || i.title \
         || ' thr=' || coalesce(i.metadata_json::jsonb ->> 'threshold', '-') \
         || ' note=' || coalesce(i.metadata_json::jsonb ->> 'note', '-') \
         || ' ack=' || coalesce((extract(epoch FROM i.acknowledged_at \
                                  - TIMESTAMPTZ '2026-01-01 00:00:00+00') / 60)::bigint::text, '-') \
         || ' ev=' || (SELECT count(*) FILTER (WHERE e.event_type = 'Superseded')::text || '/' \
                       || count(*) FILTER (WHERE e.event_type = 'SeverityRaised')::text \
                       FROM incident_events e WHERE e.incident_id = i.id) \
         || ' notified=' || (i.last_notified_at IS NOT NULL)::text, E'\\n' ORDER BY i.id) AS text FROM incidents i",
    )
    .await
}

/// What the collapse must make of `members`, written as a model (never as the statement): per condition the survivor
/// is the keyed incident if there is one, else the oldest; the others are closed under the key; the survivor adds the
/// repeats of the closed ones (each counting at least one), is Critical if any member was, takes the title of the
/// newest Critical one when it is promoted, keeps its own metadata when keyed (taking that one's threshold) and takes
/// the whole metadata of that one when keyless, carries the latest acknowledgement among the members of ITS severity.
fn model(members: &[Member]) -> String {
    use std::collections::BTreeMap;
    let mut lines: BTreeMap<u32, String> = BTreeMap::new();
    let k = |m: &Member| key(m.cond);
    let line = |m: &Member,
                key: Option<String>,
                rep: i32,
                open: bool,
                sev: bool,
                title: u32,
                (thr, note): (i32, u32),
                ack: Option<u32>,
                ev: (u32, u32),
                notified: bool| {
        format!(
            "{:012x} key={} rep={rep} open={open} sev={} title=t{title} thr={thr} note=n{note} ack={} \
             ev={}/{} notified={notified}",
            m.n,
            key.map_or("-".to_string(), |k| k[k.len() - 20..].to_string()),
            if sev { "Critical" } else { "Warning" },
            ack.map_or("-".to_string(), |a| a.to_string()),
            ev.0,
            ev.1,
        )
    };
    let conds: std::collections::BTreeSet<u32> = members.iter().map(|m| m.cond).collect();
    for cond in conds {
        let all: Vec<&Member> = members.iter().filter(|m| m.cond == cond).collect();
        for m in all.iter().filter(|m| m.closed) {
            lines.insert(
                m.n,
                line(
                    m,
                    None,
                    m.repeats,
                    false,
                    m.crit,
                    m.n,
                    (m.threshold, m.n),
                    None,
                    (0, 0),
                    false,
                ),
            );
        }
        let open: Vec<&Member> = all.iter().copied().filter(|m| !m.closed).collect();
        if open.len() == 1 {
            let m = open[0];
            lines.insert(
                m.n,
                line(
                    m,
                    Some(k(m)),
                    m.repeats,
                    true,
                    m.crit,
                    m.n,
                    (m.threshold, m.n),
                    m.acked.then_some(m.n),
                    (0, 0),
                    true,
                ),
            );
            continue;
        }
        let survivor = open.iter().copied().find(|m| m.keyed).unwrap_or_else(|| {
            open.iter()
                .copied()
                .max_by_key(|m| (m.age, std::cmp::Reverse(m.n)))
                .unwrap()
        });
        let crit = open.iter().any(|m| m.crit);
        let promoted = crit && !survivor.crit;
        let newest_crit = open
            .iter()
            .copied()
            .filter(|m| m.crit)
            .min_by_key(|m| (m.age, m.n));
        let repeats: i32 = open
            .iter()
            .filter(|m| m.n != survivor.n)
            .map(|m| m.repeats.max(1))
            .sum();
        let ack = open
            .iter()
            .filter(|m| m.acked && m.crit == crit)
            .map(|m| m.n)
            .max();
        let (title, meta) = match (promoted, newest_crit) {
            (true, Some(c)) if survivor.keyed => (c.n, (c.threshold, survivor.n)),
            (true, Some(c)) => (c.n, (c.threshold, c.n)),
            _ => (survivor.n, (survivor.threshold, survivor.n)),
        };
        lines.insert(
            survivor.n,
            line(
                survivor,
                Some(k(survivor)),
                survivor.repeats + repeats,
                true,
                crit,
                title,
                meta,
                ack,
                (0, u32::from(promoted)),
                true,
            ),
        );
        for m in open.iter().filter(|m| m.n != survivor.n) {
            lines.insert(
                m.n,
                line(
                    m,
                    Some(k(m)),
                    m.repeats,
                    false,
                    m.crit,
                    m.n,
                    (m.threshold, m.n),
                    m.acked.then_some(m.n),
                    (1, 0),
                    false,
                ),
            );
        }
    }
    lines.into_values().collect::<Vec<_>>().join("\n")
}

/// Run the owner-run script (a statement at a time, outside any transaction) or the start-up form.
async fn run_form(conn: &mut AsyncPgConnection, owner_script: bool) {
    if owner_script {
        for statement in statements(UP_SCRIPT) {
            exec(conn, &statement).await;
        }
    } else {
        exec(conn, baseline_schema_sql()).await;
    }
}

async fn database_with(
    members: &[Member],
    index_built: bool,
) -> (AsyncPgConnection, String, String) {
    let (url, name, admin_url) = empty_database().await;
    let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
    exec(&mut conn, baseline_schema_sql()).await;
    if !index_built {
        exec(&mut conn, "DROP INDEX idx_incidents_one_open_per_alert").await;
    }
    exec(&mut conn, &insert_table(members)).await;
    (conn, name, admin_url)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_a_seeded_table_of_stragglers_ends_as_the_model_says_in_both_forms_and_both_forms_agree()
 {
    let _ = NEEDS_DATABASE;
    for seed in [7_u64, 20_261_212] {
        let members = table(160, seed);
        let open_groups = members.iter().filter(|m| !m.closed && !m.keyed).count();
        let expected = model(&members);
        assert!(
            expected.contains("sev=Critical") && expected.contains("ev=1/0") && open_groups > 100,
            "the table has duplicates, promotions and stragglers"
        );
        let mut ends = Vec::new();
        for owner_script in [true, false] {
            let (mut conn, name, admin_url) = database_with(&members, owner_script).await;
            for run in 1..=2 {
                run_form(&mut conn, owner_script).await;
                assert_eq!(
                    state(&mut conn).await,
                    expected,
                    "seed {seed}, owner-run script: {owner_script}, run {run}"
                );
            }
            let valid = text(
                &mut conn,
                "SELECT count(*)::text AS text FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid \
                 WHERE c.relname = 'idx_incidents_one_open_per_alert' AND x.indisvalid",
            )
            .await;
            assert_eq!(valid, "1", "seed {seed}: the index is valid");
            ends.push(state(&mut conn).await);
            drop_database(&name, &admin_url).await;
        }
        assert_eq!(ends[0], ends[1], "seed {seed}: the two forms end alike");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_the_owner_run_script_restarted_after_any_statement_ends_where_an_uninterrupted_run_does()
 {
    // Every statement of the script is one transaction of its own (the build is CONCURRENTLY), so a run that is stopped
    // leaves the state after statement `k` (or, for a statement cut in the middle, the state before it): the script
    // run again from the top must end where one uninterrupted run does, from every `k`.
    let _ = NEEDS_DATABASE;
    let members = table(60, 99);
    let expected = model(&members);
    let all = statements(UP_SCRIPT);
    // (E-INC-6, 701.1: eight, the check of the index ends the script; E-INC-7: nine, the check that no key is held
    // twice follows the keying)
    // (E-INC-8, 701.1: ten, the check of the columns is the first)
    assert_eq!(all.len(), 10, "the ten statements of the script");
    for stopped_after in 0..=all.len() {
        let (mut conn, name, admin_url) = database_with(&members, true).await;
        for statement in &all[..stopped_after] {
            exec(&mut conn, statement).await;
        }
        run_form(&mut conn, true).await;
        assert_eq!(
            state(&mut conn).await,
            expected,
            "stopped after statement {stopped_after}, then run again"
        );
        drop_database(&name, &admin_url).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa5_the_owner_run_script_fails_on_an_invalid_index_and_leaves_it_as_it_was() {
    // E-INC-6 (N-2, 701.1: this was the QA's PIN that the script said nothing): an interrupted `CREATE INDEX
    // CONCURRENTLY` leaves an INVALID index under the same name. The build statement is `IF NOT EXISTS`, so it takes the
    // invalid one for present and builds nothing; the script now ENDS with a check that fails (the owner's run, with
    // `ON_ERROR_STOP`, has rc 3) and names the remedy, and the index stays as it was (the owner drops it: the header's
    // statement). The start-up form repairs it by itself.
    let _ = NEEDS_DATABASE;
    let members = table(20, 3);
    let (mut conn, name, admin_url) = database_with(&members, true).await;
    run_form(&mut conn, true).await; // a valid index: the check passes
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    let valid = "SELECT x.indisvalid::text AS text FROM pg_index x \
                 WHERE x.indexrelid = 'idx_incidents_one_open_per_alert'::regclass";
    let all = statements(UP_SCRIPT);
    for statement in &all[..9] {
        exec(&mut conn, statement).await;
    }
    let failure = conn
        .batch_execute(&all[9])
        .await
        .expect_err("the check of the index fails on an invalid index")
        .to_string();
    for word in [
        "idx_incidents_one_open_per_alert",
        "INVALID",
        "the owner must drop it",
        "run this script again",
    ] {
        assert!(
            failure.contains(word),
            "the message names `{word}`: {failure}"
        );
    }
    assert_eq!(
        text(&mut conn, valid).await,
        "false",
        "the owner-run script left the invalid index as it was"
    );
    assert!(UP_SCRIPT.contains("DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert"));
    // the owner's remedy: drop it, run the script again: it builds the index and ends cleanly
    exec(
        &mut conn,
        "DROP INDEX CONCURRENTLY idx_incidents_one_open_per_alert",
    )
    .await;
    run_form(&mut conn, true).await;
    assert_eq!(text(&mut conn, valid).await, "true", "rebuilt and valid");
    exec(
        &mut conn,
        "UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'idx_incidents_one_open_per_alert'::regclass",
    )
    .await;
    run_form(&mut conn, false).await;
    assert_eq!(
        text(&mut conn, valid).await,
        "true",
        "the start-up form drops it and builds it again"
    );
    drop_database(&name, &admin_url).await;
}
