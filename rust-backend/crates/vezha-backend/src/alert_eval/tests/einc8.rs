//! VEZHA-208 E-INC-8: the owner's decision of 2026-12-13 (no raw SQL literal is added to application code): the legacy-incident
//! lookup and the database's clock of the offline pass are the adapter's typed statements (`vezha_adapter_postgres::incident_reads`),
//! reached through the application's `IncidentReads` port from `PgPool::incident_reads`. What the evaluator must still do with
//! them, proved here: a lookup that cannot be had keeps the incident QUIET (a missed repeat is repaired by the next message, a
//! duplicate never is), the evaluator's start refuses a string the adapter cannot use, and the start-up read of the one-open index
//! finds the table through the search path (F-QA7-4). The statements themselves are proved against the text they replaced in
//! `vezha-adapter-postgres/tests/incident_reads_contract.rs`. A child module of the evaluator tests.

use super::einc3::{old_incident, old_metadata};
use super::*;
use crate::bootstrap::config::{INCIDENT_READS_POOL_MAX_SIZE, incident_reads_pool_config};
use crate::{adoption_of, read_start_up_indexes};

/// The text of the production part of the evaluator (everything before its tests).
fn production() -> String {
    let source = include_str!("../../alert_eval.rs").replace("\r\n", "\n");
    source[..source.find("#[cfg(test)]").unwrap_or(source.len())].to_owned()
}

// ---------------------------------------------------------------------------
// Plain tier
// ---------------------------------------------------------------------------

#[test]
fn the_evaluator_names_no_statement_text_for_the_legacy_lookup_or_the_clock() {
    // the owner's decision: no raw SQL literal is ADDED to application code. The literals of the file that existed before the
    // E-INC chain stay (the arch gate counts them); the two the chain had added, the legacy lookup and `SELECT NOW()`, are gone
    let source = production();
    for text in [
        "LEGACY_INCIDENT_SQL",
        "SELECT NOW()",
        "split_part(",
        "pg_input_is_valid(c.",
        "MATERIALIZED",
    ] {
        assert!(!source.contains(text), "{text} is not in the evaluator");
    }
    let find = source
        .split("async fn find_open(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("find_open");
    assert!(
        find.contains("legacy_open(reads"),
        "the legacy lookup is the adapter's"
    );
    let clock = source
        .split("async fn database_clock(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("database_clock");
    assert!(clock.contains("reads.database_time()") && !clock.contains("query_one"));
}

#[test]
fn the_incident_reads_pool_is_small_and_has_the_business_strings_bounds() {
    let pool = incident_reads_pool_config("postgres://u@db.example:5432/vezha", 10)
        .expect("a usable string");
    assert_eq!(pool.max_size, INCIDENT_READS_POOL_MAX_SIZE);
    assert_eq!(INCIDENT_READS_POOL_MAX_SIZE, 2);
    // never larger than the in-tree pool it belongs to
    let one = incident_reads_pool_config("postgres://u@db.example:5432/vezha", 1)
        .expect("a usable string");
    assert_eq!(one.max_size, 1);
    // a string that asks for TLS cannot be used by the adapter: the configuration is an error that names no value
    let tls = incident_reads_pool_config(
        "postgres://u:secret-value@db.example/vezha?sslmode=require",
        10,
    )
    .expect_err("the adapter has no TLS");
    assert!(!format!("{tls:#}").contains("secret-value"), "{tls:#}");
}

#[test]
fn an_unconnected_pool_has_no_incident_reads_and_a_clone_shares_the_handle_of_its_pool() {
    // a pool with no string (the test-only `unconnected`) cannot be configured: `None`, which the callers treat as a failed read
    assert!(PgPool::unconnected().incident_reads().is_none());
    let modes = &include_str!("../../bootstrap/modes.rs").replace("\r\n", "\n");
    let evaluator = modes
        .split("ServiceMode::AlertEvaluator => {")
        .nth(1)
        .and_then(|rest| rest.split("ServiceMode::Notifications").next());
    let evaluator = evaluator.expect("the evaluator arm");
    assert!(
        evaluator.contains("business_db.incident_reads().context(")
            && evaluator.find("business_db.incident_reads()")
                < evaluator.find("tokio::spawn(alert_eval::run("),
        "the start of the evaluator refuses a string the adapter cannot use, before it spawns the worker"
    );
}

// ---------------------------------------------------------------------------
// Database tier
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_lookup_that_cannot_be_had_keeps_the_incident_quiet_and_a_lookup_that_can_adopts_it()
 {
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_600,
        Some(&old_metadata(&rule, Some("default"))),
    )
    .await;
    let key = vezha_domain::alerting_incident::rule_alert_key(rule.id, "default");
    // the reads of the world's pool: the legacy incident is found, as a legacy one
    let found = w
        .find(&key, LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX)
        .await
        .unwrap();
    assert!(found.is_some_and(|open| open.legacy));
    // a pool of the same shape whose reads cannot connect (the dead address of the reads, the live client of the keyed statement)
    let dead = w
        .biz_pool
        .with_connection_string("postgres://postgres@127.0.0.1:1/none".to_string());
    let reads = dead.incident_reads();
    let answer = find_open(
        &w.biz,
        reads.as_deref(),
        (w.id("cluster_id"), w.id("server_id"), &key),
        (LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX),
    )
    .await;
    assert!(
        answer.is_err(),
        "no answer is an Err, which `existing` turns into Quiet: never a second incident"
    );
    // with no reads at all (the adapter could not be configured) the same
    let none = find_open(
        &w.biz,
        None,
        (w.id("cluster_id"), w.id("server_id"), &key),
        (LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX),
    )
    .await;
    assert!(none.is_err());
    // and once the index is built (`Settled`) the lookup is not even tried
    let settled = find_open(
        &w.biz,
        None,
        (w.id("cluster_id"), w.id("server_id"), &key),
        (LegacyAdoption::Settled, LEGACY_CANDIDATES_MAX),
    )
    .await;
    assert!(matches!(settled, Ok(None)));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_clock_is_read_through_the_adapter_and_an_unreadable_one_is_a_failed_scan() {
    let w = world().await;
    let read = database_clock(&w.biz_pool).await.expect("the clock");
    let again = database_clock(&w.biz_pool).await.expect("the clock");
    assert!(datetime::unix_secs(again) >= datetime::unix_secs(read));
    // the pool of the same shape on a dead address: no clock, which `offline_tick` turns into a failed scan
    let dead = w
        .biz_pool
        .with_connection_string("postgres://postgres@127.0.0.1:1/none".to_string());
    assert!(database_clock(&dead).await.is_none());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn f_qa7_4_the_start_up_read_finds_the_one_open_index_of_the_table_through_the_search_path() {
    // F-QA7-4: the read asked for the index in `current_schema()`. With the tables and a VALID index in `public` and
    // `search_path = other, public` (an existing empty schema first) it answered "absent": a false warning at every start, the
    // refusal above 2 000 open incidents and, at or below, a build of the same index again. The table decides now
    let w = world().await;
    w.biz.batch_execute("CREATE SCHEMA other").await.unwrap();
    let valid = |read: Option<(bool, bool, i64)>| read.map(|(_, absent, _)| absent);
    assert_eq!(
        valid(read_start_up_indexes(&w.biz).await),
        Some(false),
        "the default path: present"
    );
    w.biz
        .batch_execute("SET search_path = other, public")
        .await
        .unwrap();
    let current: String = w
        .biz
        .query_one("SELECT current_schema()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(current, "other");
    let read = read_start_up_indexes(&w.biz).await;
    assert_eq!(
        valid(read),
        Some(false),
        "present, found by the table and not by the current schema"
    );
    assert_eq!(adoption_of(read), LegacyAdoption::Settled);
    // and when the table has none, it is absent in either path
    w.biz
        .batch_execute("SET search_path = public")
        .await
        .unwrap();
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    w.biz
        .batch_execute("SET search_path = other, public")
        .await
        .unwrap();
    assert_eq!(
        valid(read_start_up_indexes(&w.biz).await),
        Some(true),
        "absent: the table has no such index"
    );
}
