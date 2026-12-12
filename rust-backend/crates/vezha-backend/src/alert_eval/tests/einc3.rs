//! VEZHA-208 E-INC-3: the follow-ups of the E-INC-2 QA review that need a database. QF-1 the keyless open incidents of
//! the release before the keys are ADOPTED at the first evaluation (keyed, not announced again), QF-2 the mass-flip cap
//! across clusters is wired to the scan's census of the installation, QF-5 the closing words of a raised incident after
//! edits, of a deleted rule and of a group incident, QF-6 the offline tick runs on the database's clock. The domain
//! halves are in `vezha-domain` (`alerting_offline_einc3_tests`, `alerting_offline_qa_tests`), the migration's halves
//! in the adapter's `incident_one_open_schema.rs`. Database tier. A child module of the evaluator tests; no test
//! waits: the clock of the offline pass is an argument and the cooldowns are moved back with an `UPDATE`.

use super::qa_einc::{backdate, events_of, fire, open_count, subjects};
use super::*;
use vezha_domain::alerting_incident::legacy_alert_key;

/// The metadata the release before the keys wrote for a rule incident (`dim_hash` default).
pub(super) fn old_metadata(rule: &EvaluatorRule, dim: Option<&str>) -> String {
    let dim = dim.map_or(String::new(), |d| format!(r#","dim_hash":"{d}""#));
    format!(
        r#"{{"rule_id":"{}","metric_key":"{}","avg_value":90.0,"threshold":80{dim}}}"#,
        rule.id, rule.metric_key
    )
}

/// An open `MetricAlert` of the fixture's server stored WITHOUT a key, as the release before the keys left it.
pub(super) async fn old_incident(
    w: &World,
    severity: &str,
    started_ago_secs: i64,
    metadata: Option<&str>,
) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, 'old', 'MetricAlert', $3, false,
                     NOW() - make_interval(secs => $4), $5)",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &severity,
                &(started_ago_secs as f64),
                &metadata,
            ],
        )
        .await
        .unwrap();
}

/// The next start-up of a service on a database with `padding` open incidents of another type (so that the count is
/// over the refusal threshold), the one-open index missing: the schema script refuses and keys nothing.
pub(super) async fn refused_start_up(w: &World, padding: i32) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at)
             SELECT gen_random_uuid(), $1, NULL, 'pad', 'Maintenance', 'Warning', false, NOW()
             FROM generate_series(1, $2::INT)",
            &[&w.id("cluster_id"), &padding],
        )
        .await
        .unwrap();
    w.biz
        .batch_execute("DROP INDEX idx_incidents_one_open_per_alert")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        0,
        "refused: no index"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NOT NULL")
            .await,
        0,
        "nothing keyed"
    );
}

async fn four_old_rules(w: &World) -> Vec<EvaluatorRule> {
    let mut rules = Vec::new();
    for i in 0..4 {
        let name = format!("cpu.core{i}");
        let rule = w.rule(&name, "Above", Some(80), Some(95), 300, None).await;
        old_incident(
            w,
            "Warning",
            2 * 86_400,
            Some(&old_metadata(&rule, Some("default"))),
        )
        .await;
        rules.push(rule);
    }
    rules
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_qf1_a_refused_start_up_keeps_the_old_incidents_and_tells_nobody_again() {
    // E-INC-3 (QF-1), FLIPPED from `qa_pin_a_refused_start_up_leaves_the_old_incidents_keyless_so_the_evaluator_tells_
    // each_one_again_as_new` (701.1): 4 old open incidents, 8 notices and 8 open incidents (two per condition) at the
    // first messages after a refused start-up. The evaluator now ADOPTS an old keyless incident of the breaching
    // condition: it gets its key and a last notice of now, an `Adopted` event, and nothing is announced. The padding is
    // over the (new) threshold of 2 000.
    let w = world().await;
    w.channels().await;
    let rules = four_old_rules(&w).await;
    refused_start_up(&w, 2_000).await;
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE type = 'MetricAlert' AND ended_at IS NULL")
            .await,
        4,
        "the four old incidents, not eight"
    );
    assert!(
        subjects(&w).await.is_empty(),
        "no notice at all: nothing is told again as new"
    );
    assert!(w.published("vezha.incident.started").await.is_empty());
    assert_eq!(
        w.count(
            "SELECT count(*) FROM incidents WHERE title = 'old' AND alert_key LIKE 'rule:%:default' \
             AND last_notified_at IS NOT NULL AND repeat_count = 0 AND ended_at IS NULL"
        )
        .await,
        4,
        "the old incidents are keyed, have a last notice of now and no repeat"
    );
    assert_eq!(events_of(&w, "Adopted").await, 4);
    assert_eq!(
        events_of(&w, "AlertTriggered").await,
        0,
        "nothing opened as new"
    );
    // the breach goes on inside the window: quiet, and the adoption happens once
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 86.0).await;
    }
    assert!(subjects(&w).await.is_empty());
    assert_eq!(events_of(&w, "Adopted").await, 4);
    // one cooldown later they are told again, once each, like any other incident
    backdate(&w, 301).await;
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 86.0).await;
    }
    let told = subjects(&w).await;
    assert_eq!(
        told.len(),
        8,
        "4 incidents x the owner's two channels: {told:?}"
    );
    assert!(told.iter().all(|s| s.ends_with("(repeat 1)")), "{told:?}");
    // the collapse that follows (the padding is closed, the start-up form builds the index) finds nothing to collapse
    w.biz
        .batch_execute("UPDATE incidents SET ended_at = NOW() WHERE title = 'pad'")
        .await
        .unwrap();
    w.biz
        .batch_execute(crate::BUSINESS_SCHEMA_SQL)
        .await
        .unwrap();
    assert_eq!(open_count(&w).await, 4);
    assert_eq!(
        events_of(&w, "Superseded").await,
        0,
        "nothing was duplicated"
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_adopted_incident_that_is_raised_by_the_same_breach_is_announced_as_a_raise() {
    // an old Warning incident whose condition now breaches as Critical: adopted AND raised, announced at once like any
    // raise (an escalation is never swallowed by the adoption), its metadata threshold is the Critical one now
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
    fire(&w, &rule, Severity::Crit, 97.0).await;
    let told = subjects(&w).await;
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        told.iter()
            .all(|s| s == "Alert: cpu.total Critical threshold (severity raised, repeat 1)"),
        "{told:?}"
    );
    let row = w
        .biz
        .query_one(
            "SELECT severity, repeat_count, alert_key, (metadata_json::jsonb ->> 'threshold') FROM incidents",
            &[],
        )
        .await
        .unwrap();
    let (severity, repeats, key, threshold): (String, i32, Option<String>, Option<String>) =
        (row.get(0), row.get(1), row.get(2), row.get(3));
    assert_eq!((severity.as_str(), repeats), ("Critical", 1));
    assert_eq!(key, Some(format!("rule:{}:default", rule.id)));
    assert_eq!(threshold.as_deref(), Some("95"));
    assert_eq!(events_of(&w, "Adopted").await, 1);
    assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    assert_eq!(open_count(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_incident_of_another_dimension_or_rule_is_not_adopted_and_two_old_ones_adopt_the_oldest()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let other = w
        .rule("mem.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    // an old incident of the same rule in ANOTHER dimension, and one of another rule: neither is this condition
    old_incident(
        &w,
        "Warning",
        7_200,
        Some(&old_metadata(&rule, Some("0123456789abcdef"))),
    )
    .await;
    old_incident(
        &w,
        "Warning",
        7_200,
        Some(&old_metadata(&other, Some("default"))),
    )
    .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    assert_eq!(
        open_count(&w).await,
        3,
        "a new incident opens for the condition"
    );
    assert_eq!(subjects(&w).await.len(), 2, "and it is announced");
    assert_eq!(events_of(&w, "Adopted").await, 0);
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NULL")
            .await,
        2,
        "the two others stay keyless"
    );
    // two old incidents of ONE condition (the previous release left one per cooldown): the oldest is adopted, the other
    // stays keyless and open (the auto-resolve closes it when the series is clear), nothing fails and nothing is told
    let again = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    old_incident(
        &w,
        "Warning",
        3_000,
        Some(&old_metadata(&again, Some("default"))),
    )
    .await;
    old_incident(
        &w,
        "Warning",
        9_000,
        Some(&old_metadata(&again, Some("default"))),
    )
    .await;
    let before = subjects(&w).await.len();
    fire(&w, &again, Severity::Warn, 85.0).await;
    fire(&w, &again, Severity::Warn, 86.0).await;
    assert_eq!(subjects(&w).await.len(), before, "nothing told");
    let adopted = w
        .biz
        .query(
            "SELECT started_at < NOW() - interval '2 hours' FROM incidents WHERE alert_key = $1",
            &[&format!("rule:{}:default", again.id)],
        )
        .await
        .unwrap();
    assert_eq!(adopted.len(), 1);
    assert!(adopted[0].get::<_, bool>(0), "the OLDEST was adopted");
    assert_eq!(events_of(&w, "Adopted").await, 1);
    // the keyed incident is the incident of the condition from then on (a keyless duplicate beside it is not asked
    // for): one cooldown later IT notifies again, once per channel
    backdate(&w, 301).await;
    fire(&w, &again, Severity::Warn, 87.0).await;
    let told = subjects(&w).await;
    assert_eq!(told.len(), before + 2, "{told:?}");
    assert!(
        told[before..].iter().all(|s| s.ends_with("(repeat 1)")),
        "{told:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_old_group_incident_is_adopted_and_a_damaged_one_never_is() {
    let w = world().await;
    w.channels().await;
    let (group, rules) = super::dev111::group_of_two(&w, 300).await;
    let metadata = format!(
        r#"{{"group_id":"{group}","rule_ids":["{}","{}"],"metric_keys":["cpu.total","mem.used_pct"]}}"#,
        rules[0].id, rules[1].id
    );
    // the group fires on a Critical worst breach, so the old Critical incident is not raised either
    old_incident(&w, "Critical", 3_600, Some(&metadata)).await;
    for damaged in [Some(r#"{"group_id":"#), Some("garbage"), None] {
        old_incident(&w, "Warning", 3_600, damaged).await;
    }
    super::dev111::fire_groups(&w, &rules).await;
    assert!(
        subjects(&w).await.is_empty(),
        "the old group incident is not announced again"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        4,
        "no new incident"
    );
    assert_eq!(
        w.count(&format!(
            "SELECT count(*) FROM incidents WHERE alert_key = 'group:{group}' AND severity = 'Critical'"
        ))
        .await,
        1
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key IS NULL")
            .await,
        3,
        "the damaged ones are never keyed"
    );
    assert_eq!(events_of(&w, "Adopted").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_adoption_reads_the_condition_the_way_the_migration_and_legacy_alert_key_do() {
    // the lookup (`find_open`) matches a keyless row by the key it is asked for; `legacy_alert_key` is the
    // domain's reading of the same metadata. Over a table of shapes the two agree on every probe (a mismatch would let
    // an old incident be announced again, or adopt an incident of another condition).
    let w = world().await;
    let (r1, r2) = (
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
    );
    let g1 = "33333333-3333-4333-8333-333333333333";
    let upper = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA";
    let long = "x".repeat(65);
    let cases: Vec<(&str, Option<String>)> = vec![
        ("rule, no dim", Some(format!(r#"{{"rule_id":"{r1}"}}"#))),
        (
            "rule, dim",
            Some(format!(r#"{{"rule_id":"{r1}","dim_hash":"abcd"}}"#)),
        ),
        (
            "rule, upper-case id",
            Some(format!(r#"{{"rule_id":"{upper}"}}"#)),
        ),
        (
            "group",
            Some(format!(r#"{{"group_id":"{g1}","rule_ids":["{r1}"]}}"#)),
        ),
        (
            "group and rule",
            Some(format!(r#"{{"group_id":"{g1}","rule_id":"{r1}"}}"#)),
        ),
        (
            "rule, group id not a uuid",
            Some(format!(r#"{{"group_id":"nope","rule_id":"{r1}"}}"#)),
        ),
        (
            "rule, group id a number",
            Some(format!(r#"{{"group_id":7,"rule_id":"{r1}"}}"#)),
        ),
        (
            "rule, dim a number",
            Some(format!(r#"{{"rule_id":"{r1}","dim_hash":5}}"#)),
        ),
        (
            "rule, dim null",
            Some(format!(r#"{{"rule_id":"{r1}","dim_hash":null}}"#)),
        ),
        (
            "rule, dim too long",
            Some(format!(r#"{{"rule_id":"{r1}","dim_hash":"{long}"}}"#)),
        ),
        (
            "rule id not a uuid",
            Some(r#"{"rule_id":"nope"}"#.to_string()),
        ),
        ("empty object", Some("{}".to_string())),
        ("array", Some(format!(r#"["{r1}"]"#))),
        ("not json", Some(r#"{"rule_id":"#.to_string())),
        ("null", None),
    ];
    let probes = [
        format!("rule:{r1}:default"),
        format!("rule:{r1}:abcd"),
        format!("rule:{}:default", upper.to_lowercase()),
        format!("rule:{r2}:default"),
        format!("rule:{r1}:{long}"),
        format!("group:{g1}"),
        format!("group:{r1}"),
    ];
    for (label, metadata) in &cases {
        w.biz.batch_execute("DELETE FROM incidents").await.unwrap();
        old_incident(&w, "Warning", 600, metadata.as_deref()).await;
        let domain = legacy_alert_key("MetricAlert", metadata.as_deref());
        for probe in &probes {
            // (E-INC-4: the lookup is two statements now; this is the whole of it, as `existing` runs it)
            let found = find_open(
                &w.biz,
                (w.id("cluster_id"), w.id("server_id"), probe),
                LegacyAdoption::Possible,
                LEGACY_CANDIDATES_MAX,
            )
            .await
            .unwrap();
            assert_eq!(
                found.as_ref().map(|open| open.legacy),
                (domain.as_deref() == Some(probe.as_str())).then_some(true),
                "{label}: probe {probe}, the domain reads {domain:?}"
            );
        }
    }
}

/// The plan of a statement of the lookup for `params`, as text (no timing: the tests read the shape, never a duration).
async fn lookup_plan(
    w: &World,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> String {
    let rows = w
        .biz
        .query(&format!("EXPLAIN {sql}"), params)
        .await
        .unwrap();
    rows.iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hot_statement_is_the_keyed_lookup_alone_and_the_legacy_one_parses_only_rows_that_hold_the_id()
 {
    // FLIPPED (E-INC-4, F-1 of the E-INC-3 QA review; 701.1): this test used to read the plan of ONE statement that
    // held both arms and assert that the legacy arm was "never executed" while a keyed incident is open. That is true
    // of the scan and not of the statement: the plan still held a `Gather` for the arm, and on a server with a long
    // history the executor launched parallel workers for it. Now the hot path is a statement of its own: its plan has
    // no arm for legacy rows at all (no text filter, no parse, no parallel node), and the legacy lookup, a second
    // statement, is filtered by the kind of the key and by a text match on the id before any row is parsed.
    let w = world().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             SELECT gen_random_uuid(), $1, $2, 'old', 'MetricAlert', 'Warning', false, NOW() - interval '2 days',
                    '{\"rule_id\":\"' || gen_random_uuid() || '\",\"dim_hash\":\"default\"}'
             FROM generate_series(1, 5000)",
            &[&w.id("cluster_id"), &w.id("server_id")],
        )
        .await
        .unwrap();
    fire(&w, &rule, Severity::Warn, 85.0).await;
    assert_eq!(
        events_of(&w, "Adopted").await,
        0,
        "none of the 5 000 is this rule's"
    );
    w.biz.batch_execute("ANALYZE incidents").await.unwrap();
    let (cluster, server) = (w.id("cluster_id"), w.id("server_id"));
    let hot_key = rule_alert_key(rule.id, "default");
    let hot = lookup_plan(&w, KEYED_INCIDENT_SQL, &[&cluster, &server, &hot_key]).await;
    assert!(hot.contains("idx_incidents_one_open_per_alert"), "{hot}");
    for never in ["Gather", "~~*", "metadata_json", "One-Time Filter", "CTE"] {
        assert!(
            !hot.contains(never),
            "the hot statement holds no arm for legacy rows ({never}): {hot}"
        );
    }
    // an offline key never looks at the legacy rows: the statement is cut off by the kind of the key
    let offline = lookup_plan(
        &w,
        LEGACY_INCIDENT_SQL,
        &[&cluster, &server, &"agent-offline", &LEGACY_CANDIDATES_MAX],
    )
    .await;
    assert!(offline.contains("One-Time Filter: false"), "{offline}");
    // a rule's key: the text match on the id (`~~*` is ILIKE in a plan) comes before the JSON parse of any row, and the
    // rows taken are cut at the bound (a `Limit` over a sort, inside the candidate set)
    let cold_key = rule_alert_key(uuid::Uuid::new_v4(), "default");
    let cold = lookup_plan(
        &w,
        LEGACY_INCIDENT_SQL,
        &[&cluster, &server, &cold_key, &LEGACY_CANDIDATES_MAX],
    )
    .await;
    assert!(cold.contains("~~*"), "{cold}");
    assert!(
        cold.contains("CTE cand") && cold.contains("Limit"),
        "{cold}"
    );
}

// ---------------------------------------------------------------------------
// The closing words (QF-5)
// ---------------------------------------------------------------------------

async fn the_closing_event(w: &World) -> String {
    w.biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved' ORDER BY created_at DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_qf5_a_critical_incident_whose_critical_threshold_was_edited_after_the_raise_names_the_edit()
 {
    // E-INC-3 (QF-5), FLIPPED from `qa_pin_a_critical_incident_whose_critical_threshold_was_edited_after_the_raise_
    // says_returned` (701.1): the incident opened as a Warning at 80, was raised to Critical at 95. The rule is then
    // edited twice: the Warning alert is switched off and the Critical threshold moved to 99. The words used to compare
    // the opening threshold with BOTH of today's thresholds (the disabled Warning one is still 80) and said "returned".
    // A raise now stores the Critical threshold in the metadata, and only the Critical one is compared.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    let carried: String = w
        .biz
        .query_one(
            "SELECT metadata_json::jsonb ->> 'threshold' FROM incidents",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(carried, "95", "the raise stored the Critical threshold");
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("UPDATE alert_rules SET warn_enabled = false; UPDATE alert_rules SET crit_threshold = 99")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    assert_eq!(open_count(&w).await, 0);
    let message = the_closing_event(&w).await;
    assert!(message.contains("was 95"), "{message}");
    assert!(!message.contains("returned to normal range"), "{message}");
    // the resolved notice says the same
    let body = w
        .published("vezha.notification.request")
        .await
        .iter()
        .map(|p| p.json()["body"].as_str().unwrap_or_default().to_string())
        .find(|b| b.contains("cpu.total") && !b.contains("still breaching") && !b.contains("avg="))
        .expect("the resolved notice");
    assert!(!body.contains("returned to normal range"), "{body}");
    assert!(body.contains("changed from 95"), "{body}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_raise_leaves_a_rule_that_was_not_edited_reading_as_returned_and_the_group_metadata_untouched()
 {
    // the same incident, the rule NOT edited: it closes as a returned metric, whatever level it ended at
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    fire(&w, &rule, Severity::Crit, 97.0).await;
    super::dev111::age_all(&w, 1000).await;
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    assert_eq!(
        the_closing_event(&w).await,
        "Metric returned to normal range"
    );
    // a group incident that is raised keeps its metadata (no `threshold` is invented for it)
    let (_, rules) = super::dev111::group_of_two(&w, 300).await;
    let mut triggers = HashMap::new();
    triggers.insert(rules[0].id, trigger(&rules[0], Severity::Warn, 85.0));
    triggers.insert(rules[1].id, trigger(&rules[1], Severity::Warn, 85.0));
    let telemetry = w.telemetry("server_id", 1, &[]);
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rules,
        &triggers,
        &telemetry,
    )
    .await;
    triggers.insert(rules[0].id, trigger(&rules[0], Severity::Crit, 99.0));
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &rules,
        &triggers,
        &telemetry,
    )
    .await;
    assert_eq!(
        events_of(&w, "SeverityRaised").await,
        2,
        "the rule's and the group's"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE alert_key LIKE 'group:%' AND metadata_json::jsonb ? 'threshold'")
            .await,
        0
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_qf5_a_deleted_rule_closes_its_incident_with_the_words_of_a_deleted_rule() {
    // E-INC-3 (QF-5), FLIPPED from `qa_pin_a_deleted_rule_closes_its_incident_with_the_words_of_a_returned_metric`
    // (701.1): the rule is deleted, the incident closes as an orphan after the grace of 300 s and used to say "returned
    // to normal range" although the metric was never judged
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("DELETE FROM alert_rules")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[]).await;
    assert_eq!(open_count(&w).await, 0);
    let message = the_closing_event(&w).await;
    assert!(message.contains("no longer exists"), "{message}");
    assert!(!message.contains("returned to normal range"), "{message}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_closes_with_the_words_of_its_reason() {
    // QF-5 (c): a group incident said "returned to normal range" although it names no metric that returned
    let w = world().await;
    w.channels().await;
    let (_, rules) = super::dev111::group_of_two(&w, 300).await;
    super::dev111::fire_groups(&w, &rules).await;
    super::dev111::age_all(&w, 1000).await;
    // one rule is clear: the AND-condition is no longer met
    super::dev111::resolve_with(&w, &[(&rules[0], true), (&rules[1], false)]).await;
    assert_eq!(open_count(&w).await, 0);
    let message = the_closing_event(&w).await;
    assert!(message.contains("alert group"), "{message}");
    assert!(!message.contains("returned to normal range"), "{message}");
    // the rules are gone: nothing is left to be met, the incident closes after its window and says so
    super::dev111::fire_groups(&w, &rules).await;
    super::dev111::age_all(&w, 1000).await;
    w.biz
        .batch_execute("DELETE FROM alert_rules")
        .await
        .unwrap();
    super::dev111::resolve_with(&w, &[]).await;
    assert_eq!(open_count(&w).await, 0);
    let message = the_closing_event(&w).await;
    assert!(
        message.contains("rules of the alert group no longer exist"),
        "{message}"
    );
    assert!(!message.contains("returned to normal range"), "{message}");
}

// ---------------------------------------------------------------------------
// The installation-wide cap (QF-2)
// ---------------------------------------------------------------------------

/// `clusters` clusters of `servers` servers each, owned by the fixture's owner, last seen `ago` seconds before `now`.
async fn more_clusters(w: &World, clusters: usize, servers: usize, ago: i64, now: Timestamp) {
    let seen = datetime::plus_seconds(now, -ago);
    for _ in 0..clusters {
        let cluster = uuid::Uuid::new_v4();
        w.biz
            .execute(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ($1, $2, $3, 120)",
                &[&cluster, &w.id("owner_user_id"), &format!("c-{cluster}")],
            )
            .await
            .unwrap();
        w.biz
            .execute(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                                      last_seen_at)
                 SELECT gen_random_uuid(), $1, 's-' || g || '-' || gen_random_uuid()::text, 'h', 'linux', '',
                        false, 'Active', $2
                 FROM generate_series(1, $3::INT) g",
                &[&cluster, &seen, &(servers as i32)],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_qf2_eight_clusters_of_five_silent_servers_are_held_across_clusters_and_reported_after_the_grace()
 {
    // E-INC-3 (QF-2), FLIPPED from `qa_pin_the_mass_flip_limit_is_per_cluster_so_eight_small_clusters_flip_together`
    // (701.1): 8 clusters x 5 servers silent for 900 s were 40 incidents and 80 notices at the second sighting. The
    // cap across clusters (max(5, 25 % of the 40 servers) = 10) holds them: nothing opens and nothing is sent until the
    // grace of 120 s is over, and then (a real outage of all forty) every server is reported once.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    more_clusters(&w, 8, 5, 900, now).await;
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    w.offline_once(datetime::plus_seconds(now, 30 + 119)).await;
    assert_eq!(open_count(&w).await, 0, "held inside the grace");
    assert!(subjects(&w).await.is_empty(), "no notice");
    w.offline_once(datetime::plus_seconds(now, 30 + 120)).await;
    assert_eq!(open_count(&w).await, 40, "reported after the grace");
    assert_eq!(subjects(&w).await.len(), 80);
    w.offline_once(datetime::plus_seconds(now, 30 + 135)).await;
    assert_eq!(subjects(&w).await.len(), 80, "once");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cap_across_clusters_counts_every_server_of_the_installation_not_only_the_clusters_that_report()
 {
    // the same eight clusters, inside an installation that has one more cluster of 200 healthy servers: 40 of 240
    // servers (limit max(5, 60) = 60) are not a mass flip. The census is the scan's: the servers of every cluster that
    // can be judged, also the clusters with nothing to report.
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    more_clusters(&w, 8, 5, 900, now).await;
    more_clusters(&w, 1, 200, 0, now).await;
    let scan = scan_offline(&w.biz_pool, now).await.expect("the scan");
    let judged = w
        .count(
            "SELECT count(*) FROM servers WHERE last_seen_at IS NOT NULL AND NOT platform_paused",
        )
        .await;
    assert_eq!(scan.installation as i64, judged, "the census of the scan");
    assert!(judged >= 240);
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(
        open_count(&w).await,
        40,
        "no hold: 40 are under the quarter of the installation"
    );
    assert_eq!(subjects(&w).await.len(), 80);
}

// ---------------------------------------------------------------------------
// The database's clock (QF-6)
// ---------------------------------------------------------------------------

async fn clock_timestamp(w: &World) -> Timestamp {
    w.biz
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_clock_is_the_databases_now() {
    // bracketed by two readings of the database's own clock: no threshold, no process clock
    let w = world().await;
    let before = clock_timestamp(&w).await;
    let got = database_clock(&w.biz_pool).await.expect("the clock");
    let after = clock_timestamp(&w).await;
    assert!(
        datetime::unix_secs(before) <= datetime::unix_secs(got)
            && datetime::unix_secs(got) <= datetime::unix_secs(after),
        "{before:?} <= {got:?} <= {after:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_qf6_the_warm_up_gate_of_the_tick_is_the_age_of_the_evaluator_on_the_database_clock() {
    // E-INC-3 (QF-6): the same database stamps, two ages of the evaluator. One agent has been silent for 900 s, another
    // spoke 100 s ago (the newest beat of the installation, inside the 120 s threshold). An evaluator that started 60 s
    // before the first tick has seen no beat since it started (the newest is 100 s old): the gate is shut, whatever the
    // sightings say; one that
    // started 600 s before the first tick has (the beat is after its start): the gate is open, and the silent agent
    // opens at the second sighting 30 s later. The process clock is not in this test: the tick reads the database's.
    for (age, opens) in [(60i64, false), (600, true)] {
        let w = world().await;
        w.channels().await;
        let (silent, other) = (w.id("server_id"), uuid::Uuid::new_v4());
        w.biz
            .execute(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                                      last_seen_at)
                 VALUES ($1, $2, 'other', 'other', 'linux', '', false, 'Active', NOW() - interval '100 seconds')",
                &[&other, &w.id("cluster_id")],
            )
            .await
            .unwrap();
        w.biz
            .execute(
                "UPDATE servers SET last_seen_at = NOW() - interval '900 seconds' WHERE id = $1",
                &[&silent],
            )
            .await
            .unwrap();
        w.biz
            .execute(
                "UPDATE clusters SET offline_threshold_seconds = 120 WHERE id = $1",
                &[&w.id("cluster_id")],
            )
            .await
            .unwrap();
        let now = database_clock(&w.biz_pool).await.expect("the clock");
        let mut watch = None;
        offline_tick_at(&w.biz_pool, &w.bus, &mut watch, (now, age)).await;
        let later = datetime::plus_seconds(now, 30);
        offline_tick_at(&w.biz_pool, &w.bus, &mut watch, (later, age + 30)).await;
        assert_eq!(
            open_count(&w).await,
            i64::from(opens),
            "evaluator age {age} s"
        );
        assert_eq!(subjects(&w).await.len(), if opens { 2 } else { 0 });
    }
}
