//! VEZHA-208 E-INC-4: the cost of the open-incident lookup (F-1 of the E-INC-3 QA review). The keyed lookup is the hot
//! path ALONE, the legacy lookup is a second, bounded statement that is sent only when no keyed incident exists and
//! the start-up probe found keyless incidents (`LegacyAdoption`). A child module of the evaluator tests.
//!
//! No test measures a duration. What the review measured (a plan with parallel workers for an arm that is never
//! executed, a lookup that read the history of the server) is pinned by the TEXT of the statements, by the shape of
//! their plans (`EXPLAIN`, never a time), by the number of rows the plan takes and by the answers of the lookup
//! itself; the ratios of the lab are in rust-backend/TESTING.md, section `## VEZHA-208 E-INC-4`.

use super::einc3::{old_incident, old_metadata};
use super::qa_einc::{events_of, fire, open_count, subjects};
use super::*;
use crate::alert_pipeline::{Pipeline, create_metric_tables};
use crate::cluster_fixture;
use crate::pg_test_harness::TestDb;
use vezha_domain::alerting_incident::legacy_alert_key;

/// The text of the production part of the evaluator (everything before its tests).
fn production() -> &'static str {
    let source = include_str!("../../alert_eval.rs");
    &source[..source.find("#[cfg(test)]").unwrap_or(source.len())]
}

/// The text of the lookup module (`alert_eval/lookup.rs`: the two statements, the probe and the answer).
fn lookup_source() -> &'static str {
    include_str!("../lookup.rs")
}

/// The text of the item that starts at `signature` and ends at the next top-level item.
fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let rest = &source[start + signature.len()..];
    let end = [
        "\nasync fn ",
        "\nfn ",
        "\nconst ",
        "\npub(crate) ",
        "\npub(super) ",
        "\n/// ",
    ]
    .iter()
    .filter_map(|next| rest.find(next))
    .min()
    .unwrap_or(rest.len());
    &source[start..start + signature.len() + end]
}

// ---------------------------------------------------------------------------
// Plain tier: the statements and the wiring
// ---------------------------------------------------------------------------

/// The failed checks of one scan, kept and reported TOGETHER (a scan that stops at its first failure hides the others,
/// and a planted mutation is then only seen by the first check it breaks).
#[derive(Default)]
struct Checks(Vec<String>);

impl Checks {
    fn that(&mut self, holds: bool, what: &str) {
        if !holds {
            self.0.push(what.to_string());
        }
    }

    fn all_hold(self) {
        assert!(
            self.0.is_empty(),
            "{} check(s) failed:\n  {}",
            self.0.len(),
            self.0.join("\n  ")
        );
    }
}

#[test]
fn only_a_rule_key_and_a_group_key_can_have_a_legacy_incident() {
    let id = "11111111-1111-4111-8111-111111111111";
    let mut checks = Checks::default();
    checks.that(
        may_hold_a_legacy_incident(&format!("rule:{id}:default")),
        "a rule key can have a legacy incident",
    );
    checks.that(
        may_hold_a_legacy_incident(&format!("group:{id}")),
        "a group key can have a legacy incident",
    );
    for other in ["agent-offline", "", "rules:x", "Rule:x", ":rule:x", "ruler"] {
        checks.that(
            !may_hold_a_legacy_incident(other),
            &format!("{other:?} cannot have a legacy incident"),
        );
    }
    // the SQL filter of the legacy statement says the same words as this function
    checks.that(
        LEGACY_INCIDENT_SQL.contains("split_part($3, ':', 1) IN ('rule', 'group')"),
        "the legacy statement filters by the kind of the key",
    );
    checks.all_hold();
}

#[test]
fn the_hot_statement_holds_no_arm_for_the_incidents_of_the_release_before_the_keys() {
    // F-1: a statement that names the legacy arm is planned, and on a server with a long history launched on parallel
    // workers, whether or not the arm is executed. The hot statement is the keyed lookup and nothing else.
    let mut checks = Checks::default();
    for never in [
        "UNION",
        "WITH ",
        "metadata_json",
        "ILIKE",
        "NOT EXISTS",
        "alert_key IS NULL",
        "'MetricAlert'",
        "pg_input_is_valid",
    ] {
        checks.that(
            !KEYED_INCIDENT_SQL.contains(never),
            &format!("the hot statement names {never}"),
        );
    }
    checks.that(
        KEYED_INCIDENT_SQL.contains("alert_key = $3 AND ended_at IS NULL LIMIT 1"),
        "the hot statement is the lookup of the key, one row",
    );
    checks.that(
        KEYED_INCIDENT_SQL.contains("false AS legacy"),
        "the row of the hot statement is not a legacy one",
    );
    checks.all_hold();
}

#[test]
fn the_legacy_statement_judges_at_most_a_bounded_number_of_the_oldest_rows_that_hold_the_id() {
    // the candidate set is cut BEFORE any row is parsed or judged, in the order that picks the survivor
    let candidates = LEGACY_INCIDENT_SQL
        .split("SELECT c.id")
        .next()
        .unwrap_or_default();
    let mut checks = Checks::default();
    checks.that(
        LEGACY_INCIDENT_SQL.contains("ORDER BY t, id LIMIT $4) "),
        "the candidates are the oldest `$4` rows",
    );
    checks.that(
        candidates.contains("AS MATERIALIZED"),
        "the candidate set is materialised",
    );
    checks.that(
        candidates.contains("ILIKE"),
        "the text filter on the id is in the candidate set",
    );
    checks.that(
        candidates.contains("alert_key IS NULL"),
        "only keyless rows are candidates",
    );
    checks.that(
        !candidates.contains("pg_input_is_valid"),
        "no row is parsed before the cut",
    );
    checks.that(
        LEGACY_INCIDENT_SQL.ends_with("ORDER BY c.t, c.id LIMIT 1"),
        "the oldest judged row of the condition is the answer",
    );
    checks.that(
        LEGACY_INCIDENT_SQL.contains("true AS legacy"),
        "the row of the legacy statement is a legacy one",
    );
    checks.that(
        (1..=1_000).contains(&LEGACY_CANDIDATES_MAX),
        "the bound is at most a thousand rows",
    );
    checks.all_hold();
}

#[test]
fn the_legacy_statement_is_sent_second_and_only_when_it_can_be_needed() {
    let source = lookup_source();
    let find = item(source, "async fn find_open(");
    let keyed = find.find("KEYED_INCIDENT_SQL");
    let legacy = find.find("LEGACY_INCIDENT_SQL");
    let existing = item(production(), "async fn existing(");
    let mut checks = Checks::default();
    checks.that(
        matches!((keyed, legacy), (Some(k), Some(l)) if k < l),
        "the keyed statement is sent first",
    );
    checks.that(
        find.matches("query_opt(").count() == 2,
        "two statements, no more",
    );
    for gate in [
        "keyed.is_some()",
        "adoption == LegacyAdoption::Settled",
        "!may_hold_a_legacy_incident(key)",
    ] {
        checks.that(
            find.contains(gate),
            &format!("the second statement is behind `{gate}`"),
        );
    }
    checks.that(
        existing.contains("find_open(db, condition, legacy_adoption(), LEGACY_CANDIDATES_MAX)"),
        "the lookup of a condition is `find_open` with the answer in force and the bound",
    );
    checks.that(
        source.matches("KEYED_INCIDENT_SQL").count()
            - source.matches("[`KEYED_INCIDENT_SQL`]").count()
            == 2,
        "the keyed statement is defined once and sent once",
    );
    checks.all_hold();
}

#[test]
fn the_evaluator_asks_the_probe_once_at_its_start_and_gives_the_answer_to_every_evaluation() {
    let run = item(production(), "pub async fn run(");
    let probe = run.find("probe_legacy_adoption(&business_pool)");
    let first_message = run.find("sub.next()");
    let answer = item(lookup_source(), "fn legacy_adoption(");
    let mut checks = Checks::default();
    checks.that(
        matches!((probe, first_message), (Some(p), Some(m)) if p < m),
        "the probe is asked at the start, before any message",
    );
    checks.that(
        run.matches("probe_legacy_adoption(").count() == 1,
        "asked once per process, never again per message",
    );
    checks.that(
        run.contains("LEGACY_ADOPTION.scope(legacy, evaluation)"),
        "every evaluation runs inside the answer",
    );
    // outside an evaluator that was given an answer the lookup keeps the answer that cannot lose an adoption
    checks.that(
        answer.contains("unwrap_or(LegacyAdoption::Possible)"),
        "no answer given reads `Possible`",
    );
    checks.all_hold();
}

#[test]
fn the_probe_counts_the_rows_a_key_can_name_and_reads_no_more_than_one() {
    let probe = item(lookup_source(), "async fn probe_legacy_adoption(");
    let mut checks = Checks::default();
    checks.that(
        LEGACY_PROBE_SQL.starts_with("SELECT EXISTS ("),
        "the probe reads one row",
    );
    for needed in [
        "i.ended_at IS NULL",
        "i.alert_key IS NULL",
        "i.type = 'MetricAlert'",
        "i.server_id IS NOT NULL",
        "pg_input_is_valid",
        "group_id",
        "rule_id",
    ] {
        checks.that(
            LEGACY_PROBE_SQL.contains(needed),
            &format!("the probe counts only rows with {needed}"),
        );
    }
    // a failed probe, like an evaluator that was never given one, is `Possible`
    checks.that(
        probe.matches("LegacyAdoption::Possible").count() == 3,
        "no connection, a row, a failed read: `Possible`",
    );
    checks.that(
        probe.matches("LegacyAdoption::Settled").count() == 1,
        "`Settled` only for an empty answer",
    );
    checks.all_hold();
}

#[test]
fn no_line_this_slice_added_to_its_test_files_is_over_120_characters() {
    // rulebook 301 (N-4 of the E-INC-3 QA review: seven added lines were over); the files of the two slices
    let mut checks = Checks::default();
    for (name, text) in [
        ("einc3.rs", include_str!("einc3.rs")),
        ("einc4.rs", include_str!("einc4.rs")),
        ("qa_einc3.rs", include_str!("qa_einc3.rs")),
        ("lookup.rs", include_str!("../lookup.rs")),
    ] {
        for (number, line) in text.lines().enumerate() {
            let width = line.chars().count();
            checks.that(
                width <= 120,
                &format!("{name}:{}: {width} characters", number + 1),
            );
        }
    }
    checks.all_hold();
}

// ---------------------------------------------------------------------------
// Database tier: the lookup
// ---------------------------------------------------------------------------

/// An open keyless `MetricAlert` of the fixture's server for `rule`, dimension `dim`, started `age_secs` ago.
async fn keyless(w: &World, rule: &str, dim: &str, age_secs: i32) -> Uuid {
    let metadata = format!(r#"{{"rule_id":"{rule}","dim_hash":"{dim}","threshold":80}}"#);
    let row = w
        .biz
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
        .unwrap();
    row.get(0)
}

async fn lookup(
    w: &World,
    key: &str,
    adoption: LegacyAdoption,
    candidates: i64,
) -> Option<(Uuid, bool)> {
    find_open(
        &w.biz,
        (w.id("cluster_id"), w.id("server_id"), key),
        adoption,
        candidates,
    )
    .await
    .unwrap()
    .map(|open| (open.id, open.legacy))
}

const R1: &str = "11111111-1111-4111-8111-111111111111";
const R2: &str = "22222222-2222-4222-8222-222222222222";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_second_statement_is_sent_only_when_there_is_no_keyed_incident_and_an_adoption_is_possible()
 {
    let w = world().await;
    let old = keyless(&w, R1, "default", 600).await;
    let key = format!("rule:{R1}:default");
    // no keyed incident, an adoption possible: the legacy one is found, and it says so
    assert_eq!(
        lookup(&w, &key, LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX).await,
        Some((old, true))
    );
    // the same state with the answer `Settled`: the second statement is not sent, nothing is found
    assert_eq!(
        lookup(&w, &key, LegacyAdoption::Settled, LEGACY_CANDIDATES_MAX).await,
        None
    );
    // an offline key never has a legacy incident, whatever the answer
    assert_eq!(
        lookup(
            &w,
            "agent-offline",
            LegacyAdoption::Possible,
            LEGACY_CANDIDATES_MAX
        )
        .await,
        None
    );
    // a keyed incident of the same condition is found BEFORE the older legacy one, in either answer, and is not legacy
    let keyed: Uuid = w
        .biz
        .query_one(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json, alert_key, last_notified_at)
             VALUES (gen_random_uuid(), $1, $2, 'new', 'MetricAlert', 'Warning', false, NOW(), '{}', $3, NOW())
             RETURNING id",
            &[&w.id("cluster_id"), &w.id("server_id"), &key],
        )
        .await
        .unwrap()
        .get(0);
    for adoption in [LegacyAdoption::Possible, LegacyAdoption::Settled] {
        assert_eq!(
            lookup(&w, &key, adoption, LEGACY_CANDIDATES_MAX).await,
            Some((keyed, false)),
            "{adoption:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_lookup_takes_the_oldest_rows_up_to_its_bound_and_never_a_younger_one_of_the_condition()
 {
    // 700 open keyless incidents of ONE rule on one server, one dimension each, `d0` the oldest. The lookup judges the
    // oldest `candidates` of them: a condition inside the cut is adopted by ITS oldest row (the oracle's survivor), a
    // condition beyond it is not found (it opens a new incident, announced), and none is ever mistaken for another.
    let w = world().await;
    // stored YOUNGEST FIRST (d699 is the first row of the table), so that a cut that takes the first rows it meets
    // instead of the oldest ones (no order) is not the same as the right one
    let mut ids = vec![Uuid::nil(); 700];
    for i in (0..700_i32).rev() {
        ids[i as usize] = keyless(&w, R1, &format!("d{i}"), 100_000 - i * 10).await;
    }
    let key = |i: i32| format!("rule:{R1}:d{i}");
    for i in [0, 1, 250, 498, 499] {
        assert_eq!(
            lookup(&w, &key(i), LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX).await,
            Some((ids[i as usize], true)),
            "d{i} is inside the bound of {LEGACY_CANDIDATES_MAX}"
        );
    }
    for i in [500, 501, 699] {
        assert_eq!(
            lookup(&w, &key(i), LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX).await,
            None,
            "d{i} is beyond the bound of {LEGACY_CANDIDATES_MAX}"
        );
    }
    // the bound is the argument: three candidates find d0..d2 and nothing else, five find d4 too; none finds nothing
    for (candidates, found, missing) in [(3, 2, 3), (5, 4, 5), (0, -1, 0)] {
        for i in 0..=found {
            assert_eq!(
                lookup(&w, &key(i), LegacyAdoption::Possible, candidates)
                    .await
                    .map(|(id, _)| id),
                Some(ids[i as usize]),
                "{candidates} candidates, d{i}"
            );
        }
        assert_eq!(
            lookup(&w, &key(missing), LegacyAdoption::Possible, candidates).await,
            None,
            "{candidates} candidates, d{missing}"
        );
    }
    // the plan hands exactly the bound of rows to the judging step (the `Limit` inside the candidate set), however it
    // sorts them, and all 700 rows hold the id
    w.biz.batch_execute("ANALYZE incidents").await.unwrap();
    let plan = lookup_plan_analyzed(&w, &key(699)).await;
    let lines: Vec<&str> = plan.lines().collect();
    let cte = lines
        .iter()
        .position(|line| line.contains("CTE cand"))
        .unwrap_or_else(|| panic!("the candidate set: {plan}"));
    let taken = lines[cte..]
        .iter()
        .find(|line| line.contains("Limit (actual rows="))
        .and_then(|line| line.split("actual rows=").nth(1))
        .and_then(|rest| rest.split([' ', '.']).next())
        .and_then(|n| n.parse::<i64>().ok())
        .unwrap_or_else(|| panic!("the rows of the candidate set: {plan}"));
    assert_eq!(taken, LEGACY_CANDIDATES_MAX, "{plan}");
}

/// The plan of the legacy statement for `key` with the production bound, executed (row counts, no timing).
async fn lookup_plan_analyzed(w: &World, key: &str) -> String {
    let sql = format!("EXPLAIN (ANALYZE, TIMING OFF, COSTS OFF) {LEGACY_INCIDENT_SQL}");
    w.biz
        .query(
            &sql,
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &key,
                &LEGACY_CANDIDATES_MAX,
            ],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_lookup_picks_the_oldest_of_every_condition_like_an_oracle_written_in_rust() {
    // 6 dimensions of two rules over 90 rows of random ages: for every condition the lookup answers the oldest row of
    // that condition (ties by id), which is what the migration's collapse keeps and what the E-INC-3 QA lab's oracle
    // judged; written here as a sort in Rust, not as SQL
    let w = world().await;
    let mut rows: Vec<(String, i32, Uuid)> = Vec::new();
    let mut seed = 7_u32;
    for i in 0..90 {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let age = 1_000 + ((seed >> 8) % 50_000) as i32;
        let (rule, dim) = (if i % 2 == 0 { R1 } else { R2 }, format!("d{}", i % 3));
        let id = keyless(&w, rule, &dim, age).await;
        rows.push((format!("rule:{rule}:{dim}"), age, id));
    }
    let keys: std::collections::BTreeSet<_> = rows.iter().map(|r| r.0.clone()).collect();
    assert_eq!(keys.len(), 6);
    for key in keys {
        let mut mine: Vec<_> = rows.iter().filter(|r| r.0 == key).collect();
        // the oldest = the largest age; two rows of one age: the smaller id
        mine.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)));
        let found = lookup(&w, &key, LegacyAdoption::Possible, LEGACY_CANDIDATES_MAX).await;
        // `started_at` is `NOW() - age` taken at each insert, so two rows may differ by the milliseconds between the
        // inserts: the oracle compares ages that differ by whole seconds, so only a tie within the same second is
        // ambiguous and is accepted from either row
        let oldest = mine[0];
        let acceptable: Vec<Uuid> = mine
            .iter()
            .filter(|r| oldest.1 - r.1 <= 1)
            .map(|r| r.2)
            .collect();
        assert!(
            found.is_some_and(|(id, legacy)| legacy && acceptable.contains(&id)),
            "{key}: found {found:?}, the oldest is {:?}",
            oldest.2
        );
    }
}

// ---------------------------------------------------------------------------
// Database tier: the answer in force decides the adoption
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evaluator_that_was_told_nothing_is_waiting_adopts_and_one_that_was_told_so_opens_a_new_incident()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_600,
        Some(&old_metadata(&rule, Some("default"))),
    )
    .await;
    // the start-up probe said `Settled` (and the incident appeared after it: the answer is the process's, cached)
    LEGACY_ADOPTION
        .scope(
            LegacyAdoption::Settled,
            fire(&w, &rule, Severity::Warn, 85.0),
        )
        .await;
    assert_eq!(events_of(&w, "Adopted").await, 0, "no adoption is tried");
    assert_eq!(
        events_of(&w, "AlertTriggered").await,
        1,
        "a new incident opened"
    );
    assert_eq!(open_count(&w).await, 2);
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NULL AND ended_at IS NULL")
            .await,
        1,
        "the old incident was left alone"
    );
    assert_eq!(
        subjects(&w).await.len(),
        2,
        "announced to the owner's two channels"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evaluator_that_was_told_an_adoption_is_possible_adopts_the_old_incident_and_announces_nothing()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_600,
        Some(&old_metadata(&rule, Some("default"))),
    )
    .await;
    LEGACY_ADOPTION
        .scope(
            LegacyAdoption::Possible,
            fire(&w, &rule, Severity::Warn, 85.0),
        )
        .await;
    assert_eq!(events_of(&w, "Adopted").await, 1);
    assert_eq!(events_of(&w, "AlertTriggered").await, 0);
    assert_eq!(open_count(&w).await, 1);
    assert!(
        subjects(&w).await.is_empty(),
        "nothing is told again as new"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_settled_evaluator_keeps_a_keyed_incident_quiet_and_repeats_it_at_the_cooldown_like_before()
 {
    // the hot path with the answer `Settled` is the E-INC-2 behaviour: one incident, a repeat at the cooldown
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let settled = LegacyAdoption::Settled;
    LEGACY_ADOPTION
        .scope(settled, async {
            fire(&w, &rule, Severity::Warn, 85.0).await;
            fire(&w, &rule, Severity::Warn, 86.0).await;
            assert_eq!(subjects(&w).await.len(), 2, "the second breach is quiet");
            super::qa_einc::backdate(&w, 301).await;
            fire(&w, &rule, Severity::Warn, 87.0).await;
        })
        .await;
    assert_eq!(open_count(&w).await, 1);
    assert_eq!(events_of(&w, "AlertRepeated").await, 1);
    assert_eq!(subjects(&w).await.len(), 4);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_evaluator_adopts_inside_the_bound_and_opens_a_new_incident_for_a_condition_beyond_it()
{
    // the production bound, through the evaluator (`existing` gives `find_open` the constant): a rule with more than
    // `LEGACY_CANDIDATES_MAX` open keyless rows on one server has its YOUNGEST condition (dimension `default`, the
    // 521st row that holds the rule's id) left alone, announced as a new incident; another rule on the same server
    // with one keyless row is adopted (the bound counts the rows that hold ONE rule's id, not the server's)
    let w = world().await;
    w.channels().await;
    let crowded = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let quiet = w
        .rule("mem.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let (crowded_id, quiet_id) = (crowded.id.to_string(), quiet.id.to_string());
    let crowd = LEGACY_CANDIDATES_MAX as i32 + 20;
    for i in 0..crowd {
        keyless(&w, &crowded_id, &format!("d{i}"), 200_000 - i * 10).await;
    }
    let beyond = keyless(&w, &crowded_id, "default", 10).await;
    let inside = keyless(&w, &quiet_id, "default", 10).await;
    fire(&w, &crowded, Severity::Warn, 85.0).await;
    assert_eq!(
        events_of(&w, "Adopted").await,
        0,
        "beyond the bound: not adopted"
    );
    assert_eq!(events_of(&w, "AlertTriggered").await, 1, "a new incident");
    assert_eq!(subjects(&w).await.len(), 2, "announced to two channels");
    fire(&w, &quiet, Severity::Warn, 85.0).await;
    assert_eq!(events_of(&w, "Adopted").await, 1, "inside the bound");
    let keyed = |id: Uuid| {
        let w = &w;
        async move {
            w.biz
                .query_one("SELECT alert_key FROM incidents WHERE id = $1", &[&id])
                .await
                .unwrap()
                .get::<_, Option<String>>(0)
        }
    };
    assert_eq!(
        keyed(beyond).await,
        None,
        "the condition beyond the bound stays keyless"
    );
    assert_eq!(
        keyed(inside).await,
        Some(format!("rule:{quiet_id}:default")),
        "the condition inside the bound is adopted"
    );
}

// ---------------------------------------------------------------------------
// Database tier: the start-up probe
// ---------------------------------------------------------------------------

/// A raw row of the incident table: (title, type, open, has a server, key, metadata).
type Raw<'a> = (
    &'a str,
    &'a str,
    bool,
    bool,
    Option<&'a str>,
    Option<&'a str>,
);

async fn insert_raw(w: &World, (title, kind, open, server, key, metadata): Raw<'_>) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    ended_at, metadata_json, alert_key)
             VALUES (gen_random_uuid(), $1, CASE WHEN $2 THEN $3::UUID END, $8, $4, 'Warning', false, NOW(),
                     CASE WHEN $5 THEN NULL ELSE NOW() END, $6, $7)",
            &[
                &w.id("cluster_id"),
                &server,
                &w.id("server_id"),
                &kind,
                &open,
                &metadata,
                &key,
                &title,
            ],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_probe_says_possible_only_for_an_open_keyless_metric_incident_that_a_key_can_name() {
    let w = world().await;
    let ask = || probe_legacy_adoption(&w.biz_pool);
    assert_eq!(ask().await, LegacyAdoption::Settled, "an empty table");
    let rule = format!(r#"{{"rule_id":"{R1}","dim_hash":"default"}}"#);
    let group = format!(r#"{{"group_id":"{R2}"}}"#);
    let key = format!("rule:{R1}:default");
    // rows that can never be adopted do not count: closed, keyed, another type, no server, damaged or unnamed metadata
    let never: Vec<Raw> = vec![
        ("raw", "MetricAlert", false, true, None, Some(&rule)),
        ("raw", "MetricAlert", true, true, Some(&key), Some(&rule)),
        ("raw", "Connectivity", true, true, None, Some(&rule)),
        ("raw", "Maintenance", true, true, None, Some(&group)),
        ("raw", "MetricAlert", true, false, None, Some(&rule)),
        (
            "raw",
            "MetricAlert",
            true,
            true,
            None,
            Some(r#"{"rule_id":"#),
        ),
        ("raw", "MetricAlert", true, true, None, Some("[1,2]")),
        ("raw", "MetricAlert", true, true, None, Some("null")),
        (
            "raw",
            "MetricAlert",
            true,
            true,
            None,
            Some(r#"{"rule_id":12}"#),
        ),
        (
            "raw",
            "MetricAlert",
            true,
            true,
            None,
            Some(r#"{"rule_id":"nope"}"#),
        ),
        (
            "raw",
            "MetricAlert",
            true,
            true,
            None,
            Some(r#"{"group_id":"nope","rule_id":7}"#),
        ),
        ("raw", "MetricAlert", true, true, None, Some("{}")),
        ("raw", "MetricAlert", true, true, None, None),
    ];
    for row in &never {
        insert_raw(&w, *row).await;
    }
    assert_eq!(
        ask().await,
        LegacyAdoption::Settled,
        "{} rows that no key can name",
        never.len()
    );
    // one row that a key can name, of any of the shapes the migration keys, is enough
    let upper = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
    for (label, metadata) in [
        ("a rule", rule.clone()),
        ("a group", group.clone()),
        (
            "an upper-case rule id",
            format!(r#"{{"rule_id":"{upper}"}}"#),
        ),
        (
            "a rule and a group",
            format!(r#"{{"group_id":"{R2}","rule_id":"{R1}"}}"#),
        ),
    ] {
        w.biz
            .batch_execute("DELETE FROM incidents WHERE title = 'one'")
            .await
            .unwrap();
        insert_raw(
            &w,
            ("one", "MetricAlert", true, true, None, Some(&metadata)),
        )
        .await;
        assert_eq!(ask().await, LegacyAdoption::Possible, "{label}");
    }
    w.biz
        .batch_execute("DELETE FROM incidents WHERE title = 'one'")
        .await
        .unwrap();
    assert_eq!(
        ask().await,
        LegacyAdoption::Settled,
        "settled again without it"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_probe_never_says_settled_for_a_row_the_domains_legacy_key_can_name() {
    // the probe and `legacy_alert_key` (the domain's reading of the same metadata, which the lookup and the migration
    // agree with) over a table of shapes: wherever the domain can name a key the probe must say `Possible`, or an old
    // incident would wait for an adoption that is never tried; the probe may say `Possible` for a row the domain
    // cannot name (a dimension over 64 characters: a superset, never a lost adoption), never `Settled` for one it can
    let w = world().await;
    let long = "x".repeat(65);
    let shapes = [
        format!(r#"{{"rule_id":"{R1}"}}"#),
        format!(r#"{{"rule_id":"{R1}","dim_hash":"abcd"}}"#),
        format!(
            r#"{{"rule_id":"{}"}}"#,
            "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
        ),
        format!(r#"{{"group_id":"{R2}","rule_ids":["{R1}"]}}"#),
        format!(r#"{{"group_id":"{R2}","rule_id":"{R1}"}}"#),
        format!(r#"{{"group_id":"nope","rule_id":"{R1}"}}"#),
        format!(r#"{{"group_id":7,"rule_id":"{R1}"}}"#),
        format!(r#"{{"rule_id":"{R1}","dim_hash":5}}"#),
        format!(r#"{{"rule_id":"{R1}","dim_hash":null}}"#),
        format!(r#"{{"rule_id":"{R1}","dim_hash":"{long}"}}"#),
        r#"{"rule_id":"nope"}"#.to_string(),
        "{}".to_string(),
        format!(r#"["{R1}"]"#),
        r#"{"rule_id":"#.to_string(),
    ];
    for metadata in &shapes {
        w.biz.batch_execute("DELETE FROM incidents").await.unwrap();
        insert_raw(&w, ("s", "MetricAlert", true, true, None, Some(metadata))).await;
        let named = legacy_alert_key("MetricAlert", Some(metadata)).is_some();
        let answer = probe_legacy_adoption(&w.biz_pool).await;
        if named {
            assert_eq!(answer, LegacyAdoption::Possible, "{metadata}");
        }
        if !metadata.contains(R1) && !metadata.contains(R2) && !metadata.contains("AAAA") {
            assert_eq!(answer, LegacyAdoption::Settled, "{metadata}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_probe_is_asked_again_at_the_next_start_and_is_settled_once_the_rows_are_keyed_closed_or_gone()
 {
    // the owner-run script (or the start-up form) keys or collapses the keyless rows; the NEXT start asks again
    let w = world().await;
    let metadata = format!(r#"{{"rule_id":"{R1}","dim_hash":"default"}}"#);
    for dim in ["a", "b", "c"] {
        let one = metadata.replace("default", dim);
        insert_raw(&w, ("k", "MetricAlert", true, true, None, Some(&one))).await;
    }
    assert_eq!(
        probe_legacy_adoption(&w.biz_pool).await,
        LegacyAdoption::Possible
    );
    // two are keyed, the third is still keyless: still possible
    w.biz
        .batch_execute(
            "UPDATE incidents SET alert_key = 'rule:' || id || ':x'
             WHERE id IN (SELECT id FROM incidents ORDER BY id LIMIT 2)",
        )
        .await
        .unwrap();
    assert_eq!(
        probe_legacy_adoption(&w.biz_pool).await,
        LegacyAdoption::Possible
    );
    // the third closes with its series: nothing is waiting any more
    w.biz
        .batch_execute("UPDATE incidents SET ended_at = NOW() WHERE alert_key IS NULL")
        .await
        .unwrap();
    assert_eq!(
        probe_legacy_adoption(&w.biz_pool).await,
        LegacyAdoption::Settled
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_probe_that_cannot_read_the_table_says_possible() {
    // a database with no schema: the statement fails, and the answer is the one that cannot lose an adoption
    let empty = TestDb::create_empty().await.expect("an empty database");
    let pool = PgPool::new(empty.url(), "einc4-probe-no-schema")
        .await
        .unwrap();
    assert_eq!(probe_legacy_adoption(&pool).await, LegacyAdoption::Possible);
}

// ---------------------------------------------------------------------------
// Database tier: the real evaluator, started once
// ---------------------------------------------------------------------------

/// The real evaluator (`run`) on a fresh business database with one CPU rule and the old incident of that rule that
/// the release before the keys left, where `before_start` says whether the old incident exists when the evaluator
/// starts. Plays a breaching server and returns the (keyed incidents, keyless open incidents, `Adopted` events,
/// `AlertTriggered` events) once the evaluator has acted on it.
async fn real_run(before_start: bool) -> (i64, i64, i64, i64) {
    let db = TestDb::create().await.expect("business database");
    let fixture = cluster_fixture::seed(&db).await;
    let metrics = TestDb::create_empty().await.expect("metrics database");
    create_metric_tables(&metrics).await;
    let biz = crate::connect_postgres(db.url(), "einc4-real-business")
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
    if before_start {
        seed_old_incident(&biz, (cluster, server, rule)).await;
    }
    let pipeline = Pipeline::start(db.url(), metrics.url()).await;
    if !before_start {
        // the evaluator has started and asked: the table held nothing then; the old incident is written afterwards
        seed_old_incident(&biz, (cluster, server, rule)).await;
    }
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
async fn the_real_evaluator_that_found_an_old_incident_at_its_start_adopts_it() {
    // the probe at the start found one keyless incident that a key can name: adoption is possible, the breach adopts
    // it (keyed, an `Adopted` event, no `AlertTriggered`, no second incident)
    let (keyed, keyless, adopted, triggered) = real_run(true).await;
    assert_eq!((keyed, keyless, adopted, triggered), (1, 0, 1, 0));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_real_evaluator_that_found_nothing_at_its_start_never_looks_for_an_old_incident_again()
{
    // the probe at the start found nothing, so the answer is `Settled` for the life of the process: an old incident
    // that appears afterwards (the release before the keys still running during a deploy) is not looked for; the
    // breach opens a new, keyed and announced incident beside it, as a condition with none does
    let (keyed, keyless, adopted, triggered) = real_run(false).await;
    assert_eq!((keyed, keyless, adopted, triggered), (1, 1, 0, 1));
}

/// The open incident of `rule` on the server that the release before the keys left, an hour old, with no key.
async fn seed_old_incident(
    biz: &tokio_postgres::Client,
    (cluster, server, rule): (Uuid, Uuid, Uuid),
) {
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
}
