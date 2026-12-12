//! VEZHA-208 E-INC-4, QA attack tests (rulebook 701.4) on the two-statement lookup, the start-up answer and the bound
//! of 500 rows, on top of the developer's `einc4.rs`. Database tier. Same rules as `qa_einc.rs`: no test waits, none
//! reads a duration, none asserts on a process-global counter. The tests named `qa4_pin_` pin what the code does TODAY
//! where the review judges it a note (`## VEZHA-208 E-INC-4 QA and TL review` in rust-backend/TESTING.md): a change
//! has to change them on purpose.

use super::dev133::{CPU, Feed, Point, age};
use super::einc3::{old_incident, old_metadata};
use super::qa_einc::{events_of, open_count};
use super::*;
use crate::alert_pipeline::{Pipeline, create_metric_tables};
use crate::cluster_fixture;
use crate::pg_test_harness::TestDb;

const R1: &str = "11111111-1111-4111-8111-111111111111";
/// `R1` with its last hex digit changed: a lookalike that does not hold the text of `R1`.
const R1_LOOKALIKE: &str = "11111111-1111-4111-8111-111111111112";
const R2: &str = "22222222-2222-4222-8222-222222222222";
const GROUP: &str = "33333333-3333-4333-8333-333333333333";

// ---------------------------------------------------------------------------
// The rolling deploy: a Settled evaluator beside an open keyless incident of the release before the keys
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_pin_a_settled_evaluator_opens_a_new_incident_beside_an_old_one_and_both_close_on_recovery()
 {
    // The risk the developer accepted (section 1 of E-INC-4): the release before the keys still runs after the
    // start-up read of the index and opens a keyless incident later. A `Settled` evaluator does not look for it: the
    // breach opens a NEW, keyed, announced incident beside it. This pins the whole consequence, which the developer's
    // tests do not: (1) two open incidents of one condition, one of them announced; (2) the recovery closes BOTH (the
    // auto-resolve reads the condition from the metadata, not from the key), so there is no incident that stays open
    // for ever and the double is transient.
    let w = world().await;
    w.channels().await;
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
    let mut agent = Feed::start(&w, vec![rule]).await;
    LEGACY_ADOPTION
        .scope(LegacyAdoption::Settled, agent.send_n(3, &[CPU]))
        .await;
    assert_eq!(open_count(&w).await, 2, "the old one and the new one");
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL AND alert_key IS NOT NULL")
            .await,
        1,
        "the new one is keyed"
    );
    assert_eq!(events_of(&w, "AlertTriggered").await, 1, "announced");
    assert_eq!(events_of(&w, "Adopted").await, 0, "nothing adopted");
    // the recovery: three clear samples, the incidents older than the cooldown
    age(&w).await;
    let clear: Point = ("cpu.total", &[], 5.0);
    LEGACY_ADOPTION
        .scope(LegacyAdoption::Settled, agent.send_n(3, &[clear]))
        .await;
    assert_eq!(open_count(&w).await, 0, "both are closed by the recovery");
    assert_eq!(events_of(&w, "AutoResolved").await, 2);
}

// ---------------------------------------------------------------------------
// The answer is given once, for the life of the evaluator: the database is not asked again
// ---------------------------------------------------------------------------

/// The real evaluator (`run`) with the answer `adoption`; `between` is run on the database AFTER the evaluator
/// subscribed and BEFORE the breach (an index built or dropped while the process runs). The old incident of the
/// release before the keys is there in both. Returns (keyed incidents, keyless open incidents, `Adopted` events,
/// `AlertTriggered` events) once the evaluator has acted.
async fn real_run_with(adoption: LegacyAdoption, between: &str) -> (i64, i64, i64, i64) {
    let db = TestDb::create().await.expect("business database");
    let fixture = cluster_fixture::seed(&db).await;
    let metrics = TestDb::create_empty().await.expect("metrics database");
    create_metric_tables(&metrics).await;
    let biz = crate::connect_postgres(db.url(), "qa-einc4-real-business")
        .await
        .unwrap();
    biz.batch_execute(
        "DELETE FROM incident_metric_snapshots; DELETE FROM incident_events;
         DELETE FROM incidents; DELETE FROM alert_rules;",
    )
    .await
    .unwrap();
    let (server, cluster, owner) = (
        fixture.id("server_id"),
        fixture.id("cluster_id"),
        fixture.id("owner_user_id"),
    );
    let rule: Uuid = biz
        .query_one(
            "INSERT INTO alert_rules (id, user_id, cluster_id, metric_key, comparator, warn_enabled,
                 warn_threshold, crit_enabled, crit_threshold, cooldown_seconds)
             VALUES (gen_random_uuid(), $1, $2, 'cpu.total', 'Above', true, 80, false, 0, 300) RETURNING id",
            &[&owner, &cluster],
        )
        .await
        .unwrap()
        .get(0);
    let metadata = format!(
        r#"{{"rule_id":"{rule}","metric_key":"cpu.total","threshold":80,"dim_hash":"default"}}"#
    );
    biz.execute(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                metadata_json)
         VALUES (gen_random_uuid(), $1, $2, 'old', 'MetricAlert', 'Warning', false, NOW() - interval '1 hour', $3)",
        &[&cluster, &server, &metadata],
    )
    .await
    .unwrap();
    let pipeline = Pipeline::start_with(db.url(), metrics.url(), adoption).await;
    biz.batch_execute(between).await.unwrap();
    for seq in 1..=8 {
        pipeline.send(
            server,
            Some(cluster),
            "session-1",
            seq,
            &[("cpu.total", &[], 95.0)],
        );
    }
    let acted = || async {
        biz.query_one(
            "SELECT count(*) FROM incident_events WHERE event_type IN ('Adopted', 'AlertTriggered')",
            &[],
        )
        .await
        .map(|row| row.get::<_, i64>(0) >= 1)
        .unwrap_or(false)
    };
    crate::alert_pipeline::wait_for("the evaluator to act on the breach", acted).await;
    let count = |sql: &'static str| {
        let biz = &biz;
        async move { biz.query_one(sql, &[]).await.unwrap().get::<_, i64>(0) }
    };
    (
        count("SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL").await,
        count("SELECT count(*) FROM incidents WHERE alert_key IS NULL AND ended_at IS NULL").await,
        count("SELECT count(*) FROM incident_events WHERE event_type = 'Adopted'").await,
        count("SELECT count(*) FROM incident_events WHERE event_type = 'AlertTriggered'").await,
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_pin_an_evaluator_told_possible_keeps_adopting_after_the_index_is_built_under_it() {
    // an owner script that builds the index while the process runs: the answer was `Possible` at its start and stays
    // so until the next start (safe: the lookup is only ever sent more often, never less)
    let rebuilt = "DROP INDEX idx_incidents_one_open_per_alert;
         CREATE UNIQUE INDEX idx_incidents_one_open_per_alert
             ON incidents (cluster_id, server_id, alert_key) WHERE ended_at IS NULL AND alert_key IS NOT NULL";
    let seen = real_run_with(LegacyAdoption::Possible, rebuilt).await;
    assert_eq!(seen, (1, 0, 1, 0), "the old incident is adopted");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_pin_an_evaluator_told_settled_never_looks_again_after_the_index_is_dropped_under_it() {
    // the index dropped while the process runs (an INVALID one rebuilt by hand, the down script): the answer was
    // `Settled` at its start and stays so; the process never asks the database again
    let dropped = "DROP INDEX idx_incidents_one_open_per_alert";
    let seen = real_run_with(LegacyAdoption::Settled, dropped).await;
    assert_eq!(seen, (1, 1, 0, 1), "a new incident beside the old one");
}

// ---------------------------------------------------------------------------
// The bound of 500 rows
// ---------------------------------------------------------------------------

/// An open keyless `MetricAlert` of the fixture's server with `metadata`, started `age_secs` ago.
async fn keyless_row(w: &World, metadata: &str, age_secs: i32) -> Uuid {
    w.biz
        .query_one(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, 'old', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $3), $4) RETURNING id",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age_secs),
                &metadata,
            ],
        )
        .await
        .unwrap()
        .get(0)
}

async fn found(w: &World, key: &str, candidates: i64) -> Option<Uuid> {
    find_open(
        &w.biz,
        (w.id("cluster_id"), w.id("server_id"), key),
        LegacyAdoption::Possible,
        candidates,
    )
    .await
    .unwrap()
    .map(|open| open.id)
}

fn rule_meta(rule: &str, dim: &str) -> String {
    format!(r#"{{"rule_id":"{rule}","dim_hash":"{dim}","threshold":80}}"#)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_many_duplicates_of_one_condition_are_adopted_by_their_oldest_row_for_a_rule_and_a_group()
 {
    // 600 open keyless rows of ONE rule condition and 600 of ONE group condition: more than the bound, but the cut is
    // a prefix in the order that picks the survivor, so the oldest row of the condition is always inside it
    let w = world().await;
    let mut oldest_rule = Uuid::nil();
    let mut oldest_group = Uuid::nil();
    for i in (0..600_i32).rev() {
        let age = 100_000 - i * 10;
        let rule = keyless_row(&w, &rule_meta(R1, "default"), age).await;
        let group = keyless_row(
            &w,
            &format!(r#"{{"group_id":"{GROUP}","rule_ids":["{R1}"],"threshold":1}}"#),
            age,
        )
        .await;
        if i == 0 {
            (oldest_rule, oldest_group) = (rule, group);
        }
    }
    assert_eq!(
        found(&w, &format!("rule:{R1}:default"), LEGACY_CANDIDATES_MAX).await,
        Some(oldest_rule)
    );
    assert_eq!(
        found(&w, &format!("group:{GROUP}"), LEGACY_CANDIDATES_MAX).await,
        Some(oldest_group)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_the_oldest_row_of_a_condition_decides_whether_it_is_inside_the_bound_not_its_younger_rows()
 {
    // 700 rows of one rule, one dimension each, `q"c{r}` the r-th oldest (a sequential scan, stored youngest first).
    // E-INC-5 (701.1, F-1): the dimensions contain a QUOTE, a spelling JSON escapes, which the text filter leaves alone
    // (the exact judge decides), so the candidates of a key are still every row that holds the rule's id, as they all
    // were before the filter. `q"x` has its oldest row at rank 500 (the last one inside) and a younger one at rank 650:
    // found by the rank-500 row. `q"y` has its oldest row at rank 501 and a younger one at 502: not found, although it
    // exists twice.
    let w = world().await;
    w.biz
        .batch_execute("SET enable_indexscan = off; SET enable_bitmapscan = off")
        .await
        .unwrap();
    let mut ids = vec![Uuid::nil(); 700];
    for r in (1..=700_i32).rev() {
        let dim = match r {
            500 | 650 => "q\"x".to_string(),
            501 | 502 => "q\"y".to_string(),
            _ => format!("q\"c{r}"),
        };
        let meta = rule_meta(R1, &dim.replace('"', "\\\""));
        ids[(r - 1) as usize] = keyless_row(&w, &meta, 200_000 - r * 10).await;
    }
    assert_eq!(
        found(&w, &format!("rule:{R1}:q\"x"), LEGACY_CANDIDATES_MAX).await,
        Some(ids[499]),
        "x is found by its oldest row (rank 500), not by the younger one"
    );
    assert_eq!(
        found(&w, &format!("rule:{R1}:q\"y"), LEGACY_CANDIDATES_MAX).await,
        None,
        "y has its oldest row at rank 501: outside, whatever else it has"
    );
    assert_eq!(
        found(&w, &format!("rule:{R1}:q\"y"), 501).await,
        Some(ids[500]),
        "with a bound of 501 it is found by its oldest"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_lookalike_ids_hold_no_text_of_the_rule_and_use_no_slot_of_the_bound() {
    // 600 open rows of a rule whose id differs from R1 in the last hex digit: none holds R1's text, so they are not
    // candidates; the one row of R1, younger than all of them, is found with the production bound
    let w = world().await;
    for i in 0..600_i32 {
        keyless_row(&w, &rule_meta(R1_LOOKALIKE, &format!("d{i}")), 500_000 - i).await;
    }
    let real = keyless_row(&w, &rule_meta(R1, "default"), 60).await;
    assert_eq!(
        found(&w, &format!("rule:{R1}:default"), LEGACY_CANDIDATES_MAX).await,
        Some(real)
    );
    // the lookalike's own rows are found by their own key. E-INC-5 (701.1, F-1): the youngest one, `d599`, used to be
    // outside the cut (the 500 oldest rows that hold the RULE's id); the bound counts the rows of the CONDITION's
    // dimension text now, `d599` is held by itself alone, so it is found like `d0`
    let own = |dim: &str| format!("rule:{R1_LOOKALIKE}:{dim}");
    assert!(found(&w, &own("d0"), LEGACY_CANDIDATES_MAX).await.is_some());
    assert!(
        found(&w, &own("d599"), LEGACY_CANDIDATES_MAX)
            .await
            .is_some()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_a_long_pile_of_duplicates_of_one_dimension_no_longer_hides_the_other_dimensions_of_the_rule()
 {
    // E-INC-5 (701.1, F-1 of the E-INC-4 QA review): this was `qa4_pin_a_long_pile_..._hides_the_other_dimensions`,
    // which pinned the finding ("a change has to change them on purpose"). The shape the E-INC incident itself had (one
    // open incident per cooldown while a breach persists): ONE dimension (`disk-a`) of a rule has 600 open keyless
    // duplicates, older than the incident of its other dimension (`disk-b`). The bound used to count the rows that
    // hold the RULE's id, so the 600 older rows filled the cut and `disk-b` was not found (a new, announced incident).
    // It counts the condition's rows now: `disk-b` is found by its own row, `disk-a` by its oldest. An installation in
    // this state is exactly one whose start-up REFUSED (more than 2 000 open incidents).
    let w = world().await;
    let mut oldest_a = Uuid::nil();
    for i in (0..600_i32).rev() {
        let id = keyless_row(&w, &rule_meta(R1, "disk-a"), 200_000 - i * 10).await;
        if i == 0 {
            oldest_a = id;
        }
    }
    let b = keyless_row(&w, &rule_meta(R1, "disk-b"), 60).await;
    assert_eq!(
        found(&w, &format!("rule:{R1}:disk-a"), LEGACY_CANDIDATES_MAX).await,
        Some(oldest_a)
    );
    assert_eq!(
        found(&w, &format!("rule:{R1}:disk-b"), LEGACY_CANDIDATES_MAX).await,
        Some(b),
        "not hidden by 600 older rows of the other dimension"
    );
    assert_eq!(
        found(&w, &format!("rule:{R1}:disk-b"), 1).await,
        Some(b),
        "found with a bound of ONE row: it is the only row that holds its text"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_pin_rows_that_only_mention_the_id_use_up_the_bound_and_hide_the_old_incident() {
    // The candidate set is cut BEFORE the rows are judged, in the order of age: 500 older open keyless rows of the
    // server whose metadata merely MENTIONS the rule's id (another rule's note, text that is not JSON) fill the cut,
    // and the rule's own, younger, adoptable incident is not found: a new, announced incident opens beside it.
    // Pinned as TODAY's behaviour (note N-1 of the review); the developer's rule is that the bound is per server and
    // per rule id text, not per judged row.
    let w = world().await;
    for i in 0..250_i32 {
        let note = format!(r#"{{"rule_id":"{R2}","dim_hash":"d{i}","note":"mentions {R1}"}}"#);
        keyless_row(&w, &note, 900_000 - i).await;
        keyless_row(&w, &format!("not json, mentions {R1} #{i}"), 800_000 - i).await;
    }
    let real = keyless_row(&w, &rule_meta(R1, "default"), 60).await;
    let key = format!("rule:{R1}:default");
    assert_eq!(found(&w, &key, LEGACY_CANDIDATES_MAX).await, None, "hidden");
    assert_eq!(
        found(&w, &key, 501).await,
        Some(real),
        "found by a bound of 501"
    );
}

/// `n` rows of the fixture's server for the rule `R1`, one dimension each (`{dim}{g}`), started `base_secs - g`
/// seconds ago: of the type `typ`, closed or open, with the key `rule:R1:{dim}{g}` or none.
async fn many_rows(
    w: &World,
    n: i32,
    (typ, closed, keyed, dim): (&str, bool, bool, &str),
    base_secs: i32,
) {
    let sql = format!(
        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at, ended_at,
                                metadata_json, alert_key)
         SELECT gen_random_uuid(), $1, $2, 'crowd', $3, 'Warning', false, NOW() - make_interval(secs => $4::FLOAT8 - g),
                CASE WHEN $5 THEN NOW() END,
                '{{\"rule_id\":\"{R1}\",\"dim_hash\":\"{dim}' || g || '\"}}',
                CASE WHEN $6 THEN 'rule:{R1}:{dim}' || g END
         FROM generate_series(1, $7::INT) g"
    );
    w.biz
        .execute(
            &sql,
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &typ,
                &f64::from(base_secs),
                &closed,
                &keyed,
                &n,
            ],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_keyed_closed_and_other_type_rows_use_no_slot_of_the_bound_and_are_never_adopted() {
    // 600 older rows of each kind that the legacy statement must never take: open KEYED incidents of the rule (other
    // dimensions), CLOSED keyless incidents of the rule (the history of a server), keyless incidents of ANOTHER type
    // that carry the rule's metadata. None may use a slot of the bound (each pile alone is bigger than the bound), and
    // none may be returned. The one adoptable row, younger than all of them, is found.
    let w = world().await;
    many_rows(&w, 600, ("MetricAlert", false, true, "k"), 900_000).await;
    many_rows(&w, 600, ("MetricAlert", true, false, "c"), 800_000).await;
    many_rows(&w, 600, ("Connectivity", false, false, "t"), 700_000).await;
    // an older CLOSED row of the very condition: the oldest row of it, but not an open incident
    let closed_same = keyless_row(&w, &rule_meta(R1, "default"), 5_000_000).await;
    w.biz
        .execute(
            "UPDATE incidents SET ended_at = NOW() WHERE id = $1",
            &[&closed_same],
        )
        .await
        .unwrap();
    let open = keyless_row(&w, &rule_meta(R1, "default"), 60).await;
    assert_eq!(
        found(&w, &format!("rule:{R1}:default"), LEGACY_CANDIDATES_MAX).await,
        Some(open)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_an_older_keyless_row_of_the_same_server_id_in_another_cluster_is_never_adopted() {
    let w = world().await;
    let theirs = keyless_row(&w, &rule_meta(R1, "default"), 7_200).await;
    w.biz
        .execute(
            "UPDATE incidents SET cluster_id = $1 WHERE id = $2",
            &[&w.id("other_cluster_id"), &theirs],
        )
        .await
        .unwrap();
    let ours = keyless_row(&w, &rule_meta(R1, "default"), 60).await;
    assert_eq!(
        found(&w, &format!("rule:{R1}:default"), LEGACY_CANDIDATES_MAX).await,
        Some(ours),
        "the older row of the other cluster is not the survivor"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa4_an_invalid_one_open_index_reads_possible_at_start_up() {
    // an interrupted `CREATE UNIQUE INDEX CONCURRENTLY` (the owner-run script, a duplicate in the way) leaves an
    // INVALID index under the same name, which enforces nothing: the start-up read must not take it for the built one
    let w = world().await;
    assert_eq!(
        crate::adoption_of(crate::read_start_up_indexes(&w.biz).await),
        LegacyAdoption::Settled
    );
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    // two open keyed rows with ONE key (no index forbids it now): the build below cannot succeed
    many_rows(&w, 1, ("MetricAlert", false, true, "dup"), 600).await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json, alert_key)
             SELECT gen_random_uuid(), cluster_id, server_id, 'dup2', type, severity, false, NOW(), metadata_json,
                    alert_key FROM incidents WHERE title = 'crowd'",
            &[],
        )
        .await
        .unwrap();
    let built = w
        .biz
        .batch_execute(
            "CREATE UNIQUE INDEX CONCURRENTLY idx_incidents_one_open_per_alert
                 ON incidents (cluster_id, server_id, alert_key) WHERE ended_at IS NULL AND alert_key IS NOT NULL",
        )
        .await;
    assert!(built.is_err(), "the duplicate refuses the build");
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
             WHERE c.relname = 'idx_incidents_one_open_per_alert' AND NOT x.indisvalid"
        )
        .await,
        1,
        "an INVALID index of that name is left behind"
    );
    assert_eq!(
        crate::adoption_of(crate::read_start_up_indexes(&w.biz).await),
        LegacyAdoption::Possible
    );
}
