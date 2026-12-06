//! VEZHA-208 E-INC-3, QA attack tests (rulebook 701.4) on the adoption of the keyless open incidents (QF-1), the cap of
//! the offline mass flip across clusters (QF-2) and its census, on top of the developer's `einc3.rs`. Database tier.
//! Same
//! rules as `qa_einc.rs`: the cooldowns are moved back with an `UPDATE`, the offline pass takes `now` as an argument,
//! no
//! test waits and no test asserts on a process-global counter. The tests named `qa_pin_` pin what the code does TODAY
//! where the review judges it a note (`## VEZHA-208 E-INC-3 QA and TL review` in rust-backend/TESTING.md): a change has
//! to change them on purpose.

use super::qa_einc::{backdate, events_of, fire, open_count, subjects};
use super::*;

async fn old_rule_incident(
    w: &World,
    severity: &str,
    started_ago_secs: i64,
    metadata: &str,
    title: &str,
) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, started_at,
                                    metadata_json)
             VALUES (gen_random_uuid(), $1, $2, $5, 'MetricAlert', $3, false,
                     NOW() - make_interval(secs => $4), $6)",
            &[
                &w.id("cluster_id"),
                &w.id("server_id"),
                &severity,
                &(started_ago_secs as f64),
                &title,
                &metadata,
            ],
        )
        .await
        .unwrap();
}

fn meta(rule: &EvaluatorRule) -> String {
    format!(
        r#"{{"rule_id":"{}","metric_key":"{}","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#,
        rule.id, rule.metric_key
    )
}

/// A start-up over `padding` open incidents of another type, the index missing: the schema script refuses.
async fn refused(w: &World, padding: i32) {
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
}

async fn adopted_ids(w: &World) -> Vec<String> {
    w.biz
        .query(
            "SELECT title FROM incidents WHERE alert_key IS NOT NULL AND ended_at IS NULL ORDER BY title",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_an_id_that_is_only_inside_the_metadata_or_only_looks_like_the_rule_is_never_adopted() {
    // the text filter of the lookup (`ILIKE '%<rule id>%'`) lets a row through that merely CONTAINS the id; the exact
    // comparison of `rule_id` must reject it. Three old incidents of OTHER conditions that contain this rule's id (in
    // another field, with a character appended, with a character missing at the end) are not this rule's, an upper-case
    // spelling of the id is (the migration keys it the same way).
    for with_real_one in [false, true] {
        let w = world().await;
        w.channels().await;
        let rule = w
            .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
            .await;
        let other = uuid::Uuid::new_v4();
        let id = rule.id.to_string();
        let tricks = [
            (
                "in a note",
                format!(r#"{{"rule_id":"{other}","note":"{id}","dim_hash":"default"}}"#),
            ),
            (
                "id with a character appended",
                format!(r#"{{"rule_id":"{id}0","dim_hash":"default"}}"#),
            ),
            (
                "id with the last character missing",
                format!(r#"{{"rule_id":"{}","dim_hash":"default"}}"#, &id[..35]),
            ),
            (
                "id of the rule as the GROUP id",
                format!(r#"{{"group_id":"{id}","dim_hash":"default"}}"#),
            ),
            (
                "rule dimension other",
                format!(r#"{{"rule_id":"{id}","dim_hash":"0123456789abcdef"}}"#),
            ),
        ];
        for (name, metadata) in &tricks {
            old_rule_incident(&w, "Warning", 3_600, metadata, name).await;
        }
        if with_real_one {
            let upper = format!(
                r#"{{"rule_id":"{}","dim_hash":"default"}}"#,
                id.to_uppercase()
            );
            old_rule_incident(&w, "Warning", 1_800, &upper, "the real one").await;
        }
        fire(&w, &rule, Severity::Warn, 85.0).await;
        let adopted = adopted_ids(&w).await;
        if with_real_one {
            assert_eq!(adopted, vec!["the real one".to_string()]);
            assert_eq!(events_of(&w, "Adopted").await, 1);
            assert_eq!(events_of(&w, "AlertTriggered").await, 0);
            assert!(subjects(&w).await.is_empty(), "nothing announced");
        } else {
            // nothing of the five is this condition: a NEW incident opens and is announced, the five stay as they were
            assert_eq!(events_of(&w, "Adopted").await, 0);
            assert_eq!(events_of(&w, "AlertTriggered").await, 1);
            assert_eq!(subjects(&w).await.len(), 2);
            assert_eq!(
                w.count(
                    "SELECT count(*) FROM incidents WHERE alert_key IS NULL AND ended_at IS NULL"
                )
                .await,
                5
            );
        }
        // the condition is keyed either way: the next breach is quiet
        fire(&w, &rule, Severity::Warn, 86.0).await;
        assert_eq!(events_of(&w, "Adopted").await, i64::from(with_real_one));
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_many_rules_on_one_server_adopt_independently_and_the_duplicates_close_with_the_series()
{
    // 12 rules over ONE server, each with an old incident and an OLD duplicate of the same condition: every rule adopts
    // exactly its own oldest incident (no rule takes another's), nothing is announced, the 12 duplicates stay open and
    // keyless (QF-1 leftover (c)) and re-notify nobody at the cooldown; when the series clears, the adopted incident
    // and its duplicate close together, each with its own event.
    let w = world().await;
    w.channels().await;
    let mut rules = Vec::new();
    for i in 0..12 {
        let rule = w
            .rule(
                &format!("cpu.core{i}"),
                "Above",
                Some(80),
                Some(95),
                300,
                None,
            )
            .await;
        old_rule_incident(&w, "Warning", 7_200, &meta(&rule), &format!("oldest {i}")).await;
        old_rule_incident(
            &w,
            "Warning",
            3_600,
            &meta(&rule),
            &format!("duplicate {i}"),
        )
        .await;
        rules.push(rule);
    }
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 85.0).await;
    }
    let adopted = adopted_ids(&w).await;
    let mut expected: Vec<String> = (0..12).map(|i| format!("oldest {i}")).collect();
    expected.sort();
    assert_eq!(
        adopted, expected,
        "each rule adopted its own oldest incident"
    );
    assert_eq!(events_of(&w, "Adopted").await, 12);
    assert!(subjects(&w).await.is_empty(), "no notice at all");
    assert_eq!(open_count(&w).await, 24, "the duplicates stay open (note)");
    // one cooldown later: 12 repeats x 2 channels, the duplicates are silent
    backdate(&w, 301).await;
    for rule in &rules {
        fire(&w, rule, Severity::Warn, 86.0).await;
    }
    assert_eq!(subjects(&w).await.len(), 24);
    // the series clears (every rule evaluated, none breaching): the 24 close, the adopted ones with the words of a
    // metric that returned
    super::dev111::age_all(&w, 1_000).await;
    let verdicts: Vec<(&EvaluatorRule, bool)> = rules.iter().map(|r| (r, false)).collect();
    super::dev111::resolve_with(&w, &verdicts).await;
    assert_eq!(open_count(&w).await, 0);
    assert_eq!(events_of(&w, "AutoResolved").await, 24);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_thirty_two_racers_adopt_one_incident_once_and_announce_one_raise() {
    // 32 evaluators (a mix of Warning and Critical breaches) meet ONE old Warning incident and its duplicate at once:
    // one adoption, one key, one Adopted event, one raise announced (two channels), no second incident
    for round in 0..4 {
        let w = world().await;
        w.channels().await;
        let rule = w
            .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
            .await;
        old_rule_incident(&w, "Warning", 7_200, &meta(&rule), "oldest").await;
        old_rule_incident(&w, "Warning", 3_600, &meta(&rule), "duplicate").await;
        let oldest: uuid::Uuid = w
            .biz
            .query_one("SELECT id FROM incidents WHERE title = 'oldest'", &[])
            .await
            .unwrap()
            .get(0);
        let mut tasks = Vec::new();
        for i in 0..32 {
            let (biz, met, bus, rule) = (
                w.biz_pool.clone(),
                w.met_pool.clone(),
                w.bus.clone(),
                rule.clone(),
            );
            let (server, cluster) = (w.id("server_id"), w.id("cluster_id"));
            let severity = if i % 4 == 0 {
                Severity::Crit
            } else {
                Severity::Warn
            };
            tasks.push(tokio::spawn(async move {
                fire_incident(
                    &biz, &met, &bus, &rule, server, cluster, severity, 97.0, "default",
                )
                .await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        // the raise rewrites the title, so the oldest incident is followed by its id
        let keyed: Vec<uuid::Uuid> = w
            .biz
            .query("SELECT id FROM incidents WHERE alert_key IS NOT NULL", &[])
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            keyed,
            vec![oldest],
            "round {round}: only the oldest is keyed"
        );
        assert_eq!(events_of(&w, "Adopted").await, 1, "round {round}");
        assert_eq!(events_of(&w, "AlertTriggered").await, 0, "round {round}");
        assert_eq!(events_of(&w, "SeverityRaised").await, 1, "round {round}");
        assert_eq!(
            open_count(&w).await,
            2,
            "round {round}: the oldest and its duplicate"
        );
        let told = subjects(&w).await;
        assert_eq!(told.len(), 2, "round {round}: {told:?}");
        assert!(
            told.iter().all(|s| s.contains("severity raised")),
            "{told:?}"
        );
        let (severity, repeats): (String, i32) = {
            let r = w
                .biz
                .query_one(
                    "SELECT severity, repeat_count FROM incidents WHERE id = $1",
                    &[&oldest],
                )
                .await
                .unwrap();
            (r.get(0), r.get(1))
        };
        assert_eq!(
            (severity.as_str(), repeats),
            ("Critical", 1),
            "round {round}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pin_a_young_duplicate_is_adopted_silently_when_the_breach_returns_before_it_has_closed()
{
    // PINS a note (N-2 of the E-INC-3 review): an old incident A and a YOUNGER duplicate B (shorter than the 300 s
    // window) of one condition. A is adopted, then the series clears: A closes (past its window) with the Resolved
    // notice,
    // B is not past its window and stays open. The breach comes back before B has closed: the lookup finds no keyed
    // incident, adopts B, and nothing is announced: the owner has been told "resolved" and is not told the new breach
    // (the repeat comes at the cooldown). A fix has to change this test on purpose.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    old_rule_incident(&w, "Warning", 7_200, &meta(&rule), "A").await;
    old_rule_incident(&w, "Warning", 60, &meta(&rule), "B").await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    assert_eq!(adopted_ids(&w).await, vec!["A".to_string()]);
    super::dev111::resolve_with(&w, &[(&rule, false)]).await;
    assert_eq!(open_count(&w).await, 1, "A closed, B (60 s old) stays");
    let told = subjects(&w).await;
    assert_eq!(told.len(), 2, "the Resolved notice: {told:?}");
    assert!(told.iter().all(|s| s.starts_with("Resolved")), "{told:?}");
    fire(&w, &rule, Severity::Warn, 90.0).await;
    assert_eq!(adopted_ids(&w).await, vec!["B".to_string()], "B is adopted");
    assert_eq!(
        subjects(&w).await.len(),
        2,
        "still only the Resolved notice: the new breach is NOT announced"
    );
    assert_eq!(events_of(&w, "Adopted").await, 2);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_the_adoption_and_the_collapse_in_one_run_add_the_duplicates_to_the_adopted_incident() {
    // a refused start-up, the evaluator adopts the oldest incident A (repeat 0), the owner then closes the padding
    // and the
    // next start-up finds <= 2000 open: its collapse keys the keyless duplicates B (a Critical one) and C, closes
    // them as
    // Superseded and ADDS them to A: repeat 0 + 1 + 1 = 2, raised to Critical and carrying B's title and metadata
    // (QF-4), the index is built, nothing is announced, and a second run changes nothing
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let crit_meta = format!(
        r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":97.0,"threshold":95,"dim_hash":"default"}}"#,
        rule.id
    );
    old_rule_incident(&w, "Warning", 7_200, &meta(&rule), "A").await;
    old_rule_incident(&w, "Critical", 3_600, &crit_meta, "B critical").await;
    old_rule_incident(&w, "Warning", 1_800, &meta(&rule), "C").await;
    refused(&w, 2_000).await;
    fire(&w, &rule, Severity::Warn, 85.0).await;
    assert_eq!(adopted_ids(&w).await, vec!["A".to_string()]);
    assert!(subjects(&w).await.is_empty());
    w.biz
        .batch_execute("UPDATE incidents SET ended_at = NOW() WHERE title = 'pad'")
        .await
        .unwrap();
    for _run in 0..2 {
        w.biz
            .batch_execute(crate::BUSINESS_SCHEMA_SQL)
            .await
            .unwrap();
        let r = w
            .biz
            .query_one(
                "SELECT title, severity, repeat_count, (metadata_json::jsonb ->> 'threshold'), alert_key
                 FROM incidents WHERE ended_at IS NULL",
                &[],
            )
            .await
            .unwrap();
        let (title, severity, repeats, threshold, key): (
            String,
            String,
            i32,
            Option<String>,
            String,
        ) = (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4));
        assert_eq!(open_count(&w).await, 1);
        assert_eq!(
            title, "B critical",
            "the raised survivor carries the Critical duplicate's title"
        );
        assert_eq!((severity.as_str(), repeats), ("Critical", 2));
        assert_eq!(threshold.as_deref(), Some("95"));
        assert_eq!(key, format!("rule:{}:default", rule.id));
        assert_eq!(events_of(&w, "Superseded").await, 2);
        assert_eq!(events_of(&w, "SeverityRaised").await, 1);
    }
    assert_eq!(
        w.count(
            "SELECT count(*) FROM pg_indexes WHERE indexname = 'idx_incidents_one_open_per_alert'"
        )
        .await,
        1
    );
    assert!(
        subjects(&w).await.is_empty(),
        "the migration announces nothing"
    );
}

// ---------------------------------------------------------------------------
// The cap across clusters: census and restart
// ---------------------------------------------------------------------------

/// One cluster of the fixture's owner with `judged` servers last seen `ago` seconds before `now` and `paused` paused
/// ones.
async fn cluster_with(w: &World, judged: i32, paused: i32, ago: i64, now: Timestamp) -> uuid::Uuid {
    let cluster = uuid::Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ($1, $2, $3, 120)",
            &[&cluster, &w.id("owner_user_id"), &format!("c-{cluster}")],
        )
        .await
        .unwrap();
    for (count, is_paused) in [(judged, false), (paused, true)] {
        w.biz
            .execute(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                                      last_seen_at)
                 SELECT gen_random_uuid(), $1, 'q-' || g || '-' || gen_random_uuid()::text, 'h', 'linux', '', $4,
                        'Active', $2
                 FROM generate_series(1, $3::INT) g",
                &[&cluster, &datetime::plus_seconds(now, -ago), &count, &is_paused],
            )
            .await
            .unwrap();
    }
    cluster
}

/// Marks every server of the fixture's cluster as seen at `at` (an alive agent that keeps the presence fresh).
async fn alive(w: &World, at: Timestamp) {
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $1 WHERE cluster_id = $2",
            &[&at, &w.id("cluster_id")],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_paused_servers_are_not_part_of_the_installation_the_cap_is_a_quarter_of() {
    // six clusters with ONE silent server each, the fixture's one live server, and a seventh cluster of 100 PAUSED
    // servers (never judged): the installation is 7 judged servers (limit max(5, 1) = 5), so six silent servers are a
    // mass flip and are held; if the paused ones counted, the limit would be 26 and all six would open at once
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    alive(&w, datetime::plus_seconds(now, -5)).await;
    for _ in 0..6 {
        cluster_with(&w, 1, 0, 900, now).await;
    }
    cluster_with(&w, 0, 100, 900, now).await;
    let scan = scan_offline(&w.biz_pool, now).await.expect("the scan");
    assert_eq!(
        scan.installation, 7,
        "census = judged (seen, not paused) servers only"
    );
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 0, "six > 5: held");
    w.offline_once(datetime::plus_seconds(now, 30 + 120)).await;
    assert_eq!(open_count(&w).await, 6, "reported after the grace");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_one_big_cluster_and_small_ones_the_small_open_at_once_and_the_big_waits_its_own_grace_only_once()
 {
    // a cluster of 60 judged servers (limit 15) whose 16 servers are silent is held by its OWN rule; three clusters of
    // four with one silent server each open at once (3 of an installation of 73: far under every limit). After the big
    // cluster's grace its 16 servers open, and are not held a second time by the installation's rule (19 of 73 would be
    // over its limit of 18 if the 16 counted again).
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    alive(&w, datetime::plus_seconds(now, -5)).await;
    let big = cluster_with(&w, 60, 0, 10, now).await;
    w.biz
        .execute(
            "UPDATE servers SET last_seen_at = $2 WHERE id IN \
                (SELECT id FROM servers WHERE cluster_id = $1 ORDER BY id LIMIT 16)",
            &[&big, &datetime::plus_seconds(now, -900)],
        )
        .await
        .unwrap();
    for _ in 0..3 {
        let small = cluster_with(&w, 4, 0, 10, now).await;
        w.biz
            .execute(
                "UPDATE servers SET last_seen_at = $2 WHERE id = \
                    (SELECT id FROM servers WHERE cluster_id = $1 LIMIT 1)",
                &[&small, &datetime::plus_seconds(now, -900)],
            )
            .await
            .unwrap();
    }
    // keep the 10 s ones fresh at every pass, as live agents do
    let refresh = |at: Timestamp| {
        let w = &w;
        async move {
            w.biz
                .execute(
                    "UPDATE servers SET last_seen_at = $1 WHERE last_seen_at > $2",
                    &[
                        &datetime::plus_seconds(at, -10),
                        &datetime::plus_seconds(now, -100),
                    ],
                )
                .await
                .unwrap();
        }
    };
    w.offline_once(now).await;
    refresh(datetime::plus_seconds(now, 30)).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(
        open_count(&w).await,
        3,
        "the three small ones; the big cluster is held"
    );
    refresh(datetime::plus_seconds(now, 30 + 119)).await;
    w.offline_once(datetime::plus_seconds(now, 30 + 119)).await;
    assert_eq!(open_count(&w).await, 3);
    refresh(datetime::plus_seconds(now, 30 + 120)).await;
    w.offline_once(datetime::plus_seconds(now, 30 + 120)).await;
    assert_eq!(
        open_count(&w).await,
        19,
        "the big cluster's 16 after its own grace"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa3_a_restart_during_the_hold_holds_again_and_never_opens_the_forty_at_once() {
    // 8 clusters of 5 silent servers (40, cap 10) are held; the evaluator restarts 100 s into the hold. The new process
    // (a new watch: its start is the database's reading minus its age) waits again: no incident before two sightings
    // and
    // the grace of its own, and then the forty are reported once (a real outage of all of them).
    let w = world().await;
    w.channels().await;
    let now = datetime::now();
    for _ in 0..8 {
        cluster_with(&w, 5, 0, 900, now).await;
    }
    alive(&w, datetime::plus_seconds(now, -5)).await;
    w.offline_once(now).await;
    w.offline_once(datetime::plus_seconds(now, 30)).await;
    assert_eq!(open_count(&w).await, 0);
    // the restart: a new watch, the first tick 100 s after the hold began, the evaluator is 60 s old
    let restart = datetime::plus_seconds(now, 130);
    alive(&w, datetime::plus_seconds(restart, -5)).await;
    let mut watch = None;
    offline_tick_at(&w.biz_pool, &w.bus, &mut watch, (restart, 60)).await;
    assert_eq!(
        open_count(&w).await,
        0,
        "the first sighting of the new process"
    );
    for (after, expected) in [(30, 0), (30 + 119, 0), (30 + 120, 40)] {
        let at = datetime::plus_seconds(restart, after);
        alive(&w, datetime::plus_seconds(at, -5)).await;
        offline_tick_at(&w.biz_pool, &w.bus, &mut watch, (at, 60 + after)).await;
        assert_eq!(
            open_count(&w).await,
            expected,
            "{after} s after the restart"
        );
    }
    assert_eq!(subjects(&w).await.len(), 80);
}

// ---------------------------------------------------------------------------
// QF-6: the offline decision reads no process wall clock (a wider scan than the developer's two tokens)
// ---------------------------------------------------------------------------

/// The text of the function that starts at `signature` and ends at the next item at the same level.
fn function_text<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let rest = &source[start + signature.len()..];
    let end = ["\nasync fn ", "\nfn ", "\nconst ", "\nstruct ", "\n/// "]
        .iter()
        .filter_map(|next| rest.find(next))
        .min()
        .unwrap_or(rest.len());
    &source[start..start + signature.len() + end]
}

#[test]
fn qa3_no_function_of_the_offline_decision_names_any_wall_clock_reading() {
    // the developer's scan names `datetime::now()` and `unix_now`; a process wall clock can also be read as
    // `SystemTime::now()`, `Utc::now()`, `OffsetDateTime::now_utc()`, `UNIX_EPOCH` or a `chrono`/`time` call. None may
    // appear in the functions that decide the offline condition; the one clock they read is `NOW()` of the database,
    // and the only `now()` is the evaluator's own MONOTONIC `tokio::time::Instant` (a duration, `booted`).
    let source = include_str!("../../alert_eval.rs");
    let stored = include_str!("../stored.rs");
    let decision = [
        function_text(source, "fn spawn_offline_watch("),
        function_text(source, "async fn offline_tick("),
        function_text(source, "async fn offline_tick_at("),
        function_text(source, "async fn database_clock("),
        function_text(source, "async fn offline_pass("),
        function_text(source, "async fn scan_offline("),
        function_text(source, "async fn agent_is_offline("),
        function_text(source, "async fn agent_is_back("),
    ];
    for (n, text) in decision.iter().enumerate() {
        for banned in [
            "SystemTime",
            "UNIX_EPOCH",
            "Utc::now",
            "Local::now",
            "now_utc",
            "OffsetDateTime",
            "datetime::now",
            "unix_now",
            "chrono::",
        ] {
            assert!(
                !text.contains(banned),
                "function {n} names `{banned}`: {text}"
            );
        }
        // `now()` is allowed only as the monotonic instant of the loop
        for (at, _) in text.match_indices("now()") {
            assert!(
                text[..at].ends_with("tokio::time::Instant::")
                    || text[..at].ends_with("std::time::Instant::"),
                "function {n} reads a clock at `{}`",
                &text[at.saturating_sub(40)..at + 5]
            );
        }
    }
    // the stored facts of the offline scan carry no clock either
    for banned in ["SystemTime", "datetime::now", "Utc::now", "now_utc"] {
        assert!(
            !function_text(stored, "pub(super) fn log_offline_plan(").contains(banned),
            "{banned}"
        );
    }
}
