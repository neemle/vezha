//! VEZHA-111: an incident fired by an alert-rule GROUP is written, published, named and resolved
//! like the incident of a rule.
//!
//! Before: the group incident stored the group id and nothing else, so the resolve query joined
//! no rule and closed it after the fixed orphan grace (300 s) whatever the group's own cooldown
//! was and EVEN WHILE every rule of the group still breached (the next message then opened a
//! second incident); it published no `vezha.incident.started`; its notification named the server
//! by id; and it left no metric samples, so its metrics route answered `[]`.
//!
//! No test here sleeps: the age of an incident is set with an `UPDATE` of `started_at` (the
//! database clock is the only clock the evaluator reads, `NOW()`) and the edges are placed 20 s
//! either side of a window, so a loaded host cannot move an incident across one.
//!
//! These are the STEP 0 tests of the ticket: they were run first on the base (VEZHA-113's branch)
//! with the one line of `fire_groups` that names the evaluator's signature adjusted, and failed
//! there (see TESTING.md, VEZHA-111). A child module of the evaluator tests.

use super::*;

/// How far either side of a window the incidents of these tests are placed.
pub(super) const MARGIN_SECS: i32 = 20;

/// A group of two rules (`cpu.total`, `mem.used_pct`, each 300 s of its own cooldown, so a window
/// that follows the RULES instead of the group is told apart) whose own cooldown is `cooldown`.
pub(super) async fn group_of_two(w: &World, cooldown: i32) -> (Uuid, Vec<EvaluatorRule>) {
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'cpu and memory', $4)",
            &[
                &group,
                &w.id("owner_user_id"),
                &w.id("cluster_id"),
                &cooldown,
            ],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, Some(group))
        .await;
    let mem = w
        .rule(
            "mem.used_pct",
            "Above",
            Some(80),
            Some(95),
            300,
            Some(group),
        )
        .await;
    (group, vec![cpu, mem])
}

/// The group fires on a message that breaches every rule of it (critical cpu 99, warning memory 85).
pub(super) async fn fire_groups(w: &World, rules: &[EvaluatorRule]) {
    let mut triggers = HashMap::new();
    triggers.insert(rules[0].id, trigger(&rules[0], Severity::Crit, 99.0));
    triggers.insert(rules[1].id, trigger(&rules[1], Severity::Warn, 85.0));
    let telemetry = w.telemetry("server_id", 1, &[]);
    evaluate_groups(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        rules,
        &triggers,
        &telemetry,
    )
    .await;
}

pub(super) async fn age_all(w: &World, secs: i32) {
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - make_interval(secs => $1), last_notified_at = NOW() - make_interval(secs => $1)",
            &[&f64::from(secs)],
        )
        .await
        .unwrap();
}

/// One auto-resolve pass of a message whose verdict on each rule is `(rule, breached)`; a rule
/// that is not listed was not evaluated on it (indeterminate).
pub(super) async fn resolve_with(w: &World, verdicts_of: &[(&EvaluatorRule, bool)]) {
    let mut verdicts = Verdicts::default();
    for (rule, breached) in verdicts_of {
        verdicts.record(rule.id, "default", *breached);
    }
    let telemetry = w.telemetry("server_id", 2, &[]);
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
}

pub(super) async fn open_incidents(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
        .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_stays_open_while_its_rules_breach_whatever_its_age_and_cooldown() {
    // Before: closed 300 s after it started (the orphan grace), so the 600 s group lost its
    // incident at 300 s although its own cooldown held the next one back for 600 s, and a group
    // of any cooldown lost it at 300 s while every rule still breached.
    let w = world().await;
    for cooldown in [600, 300, 60] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        let (_, rules) = group_of_two(&w, cooldown).await;
        fire_groups(&w, &rules).await;
        assert_eq!(open_incidents(&w).await, 1, "group cooldown {cooldown}");
        for age in [301, cooldown + MARGIN_SECS, 2 * cooldown + 301] {
            age_all(&w, age).await;
            // both rules breach on this message: the group still triggers
            resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
            assert_eq!(
                open_incidents(&w).await,
                1,
                "group cooldown {cooldown}: {age} s old and every rule still breaching must stay open"
            );
        }
        w.biz
            .batch_execute("DELETE FROM alert_rules; DELETE FROM alert_rule_groups;")
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_closes_on_the_groups_own_cooldown_once_one_of_its_rules_is_clear() {
    // (the group's cooldown, the window it resolves on: at least 60 s, the one function of
    // VEZHA-113). Before: 300 s for all of them (the 600 s group closed at 300 s, the 10 s and
    // the 60 s group stayed open until 300 s).
    let w = world().await;
    for (cooldown, window) in [(10, 60), (60, 60), (600, 600)] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        let (_, rules) = group_of_two(&w, cooldown).await;
        fire_groups(&w, &rules).await;

        // inside the window a clear rule closes nothing (firing is held back for the same time)
        age_all(&w, window - MARGIN_SECS).await;
        resolve_with(&w, &[(&rules[0], true), (&rules[1], false)]).await;
        assert_eq!(
            open_incidents(&w).await,
            1,
            "group cooldown {cooldown}: {} s old is inside the {window} s window",
            window - MARGIN_SECS
        );
        fire_groups(&w, &rules).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "group cooldown {cooldown}: firing is held back for {window} s"
        );

        // past it, one clear rule makes the AND-condition false and the incident closes
        age_all(&w, window + MARGIN_SECS).await;
        resolve_with(&w, &[(&rules[0], true), (&rules[1], false)]).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
                .await,
            1,
            "group cooldown {cooldown}: closed once past {window} s with a rule clear"
        );
        w.biz
            .batch_execute("DELETE FROM alert_rules; DELETE FROM alert_rule_groups;")
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_message_that_could_not_evaluate_the_group_closes_nothing() {
    // As a rule incident (VEZHA-133): past its window, with no rule found clear (the other one
    // breaches, or has no verdict at all), the condition is not known to be false.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 60).await;
    fire_groups(&w, &rules).await;
    age_all(&w, 60 + MARGIN_SECS).await;
    resolve_with(&w, &[]).await;
    resolve_with(&w, &[(&rules[0], true)]).await;
    resolve_with(&w, &[(&rules[1], true)]).await;
    assert_eq!(open_incidents(&w).await, 1);
    // one rule clear is enough, the other one need not have been evaluated
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(open_incidents(&w).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_publishes_incident_started_once_in_the_shape_of_a_rule_incident() {
    // Before: nothing was published for a group incident.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 600).await;
    let standalone = w
        .rule("load.1m", "Above", Some(1), Some(5), 300, None)
        .await;

    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &standalone,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        2.5,
        "default",
    )
    .await;
    fire_groups(&w, &rules).await;
    // the cooldown holds the group back: a second message publishes nothing more
    fire_groups(&w, &rules).await;

    let started = w.published("vezha.incident.started").await;
    assert_eq!(
        started.len(),
        2,
        "one for the rule incident, one for the group's: {started:?}"
    );
    assert!(
        started
            .iter()
            .all(|p| p.subject == "vezha.incident.started")
    );
    let (rule_event, group_event) = (started[0].json(), started[1].json());
    let keys = |event: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = event.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys(&group_event),
        keys(&rule_event),
        "the same payload shape as a rule incident"
    );

    let group_incident: Uuid = w
        .biz
        .query_one(
            "SELECT id FROM incidents WHERE title LIKE 'Alert group%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    // the worst breach decides the values (critical cpu 99 against the 95 critical threshold)
    assert_eq!(group_event["incident_id"], group_incident.to_string());
    assert_eq!(group_event["cluster_id"], w.id("cluster_id").to_string());
    assert_eq!(group_event["server_id"], w.id("server_id").to_string());
    assert_eq!(group_event["user_id"], w.id("owner_user_id").to_string());
    assert_eq!(group_event["metric_key"], "cpu.total");
    assert_eq!(group_event["severity"], "Critical");
    assert_eq!(group_event["avg_value"], 99.0);
    assert_eq!(group_event["threshold"], 95);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_names_the_server_by_its_alias_or_name_like_the_incident_dto() {
    // Before: `Server <uuid>: all conditions in ...`.
    let w = world().await;
    w.channels().await;
    let (_, rules) = group_of_two(&w, 60).await;
    let web = w.id("server_id");
    let body_of_last_request = |w: &World| {
        let requests = w.nats.published_on("vezha.notification.request");
        requests.last().expect("a notification request").json()["body"]
            .as_str()
            .unwrap()
            .to_string()
    };
    for alias in ["web-alias", ""] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        w.biz
            .execute(
                "UPDATE servers SET alias = $2 WHERE id = $1",
                &[&web, &alias],
            )
            .await
            .unwrap();
        fire_groups(&w, &rules).await;
        // the notification requests are the last thing the group path publishes but one; wait
        // for the marker
        let _ = w.published("vezha.notification.request").await;
        let incident: Uuid = w
            .biz
            .query_one("SELECT id FROM incidents", &[])
            .await
            .unwrap()
            .get(0);
        // the name the incident DTO gives the server of this very incident
        let dto_name: String = w
            .biz
            .query_one(
                &format!(
                    "{} WHERE incidents.id = $1",
                    crate::INCIDENT_WITH_SERVER_NAME_SQL
                ),
                &[&incident],
            )
            .await
            .unwrap()
            .get("server_name");
        assert!(
            !dto_name.is_empty() && dto_name != web.to_string(),
            "alias {alias:?}: {dto_name}"
        );
        let body = body_of_last_request(&w);
        assert!(
            body.starts_with(&format!(
                "Server {dto_name}: all conditions in 'cpu and memory' met"
            )),
            "alias {alias:?}: {body}"
        );
        assert!(!body.contains(&web.to_string()), "{body}");
    }
}
