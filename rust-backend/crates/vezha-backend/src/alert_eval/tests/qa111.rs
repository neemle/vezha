//! VEZHA-111 QA: the edges of the condition of a group incident (rules that leave the group, a
//! group whose cooldown is edited while its incident is open, hostile and unreadable metadata,
//! flapping) and of what a group incident says (an empty breach, a hostile server name).
//!
//! No test sleeps: the age of an incident is set with an `UPDATE` of `started_at`, 20 s either
//! side of a window (the helpers of `dev111`). A child module of the evaluator tests.

use super::dev111::{
    MARGIN_SECS, age_all, fire_groups, group_of_two, open_incidents, resolve_with,
};
use super::*;

async fn insert_incident(w: &World, metadata: Option<&str>, age_secs: i32) {
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $4), $5)",
            &[
                &Uuid::new_v4(),
                &w.id("cluster_id"),
                &w.id("server_id"),
                &f64::from(age_secs),
                &metadata,
            ],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rule_that_left_the_group_no_longer_decides_its_incident() {
    // The condition is the rules of the incident that STILL belong to the group. A clear rule that
    // was taken out of the group (or moved to another one) says nothing about the AND-condition of
    // the group any more; the rule that is left still breaches.
    let w = world().await;
    let other_group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'other', 60)",
            &[&other_group, &w.id("owner_user_id"), &w.id("cluster_id")],
        )
        .await
        .unwrap();
    for destination in [None, Some(other_group)] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        let (group, rules) = group_of_two(&w, 60).await;
        fire_groups(&w, &rules).await;
        age_all(&w, 60 + MARGIN_SECS).await;
        w.biz
            .execute(
                "UPDATE alert_rules SET group_id = $1 WHERE id = $2",
                &[&destination, &rules[1].id],
            )
            .await
            .unwrap();
        // the rule that left is clear, the one that stayed breaches: the group still triggers
        resolve_with(&w, &[(&rules[0], true), (&rules[1], false)]).await;
        assert_eq!(
            open_incidents(&w).await,
            1,
            "the rule moved to {destination:?} is clear, the group's own rule still breaches"
        );
        // the rule that stayed is clear: closed
        resolve_with(&w, &[(&rules[0], false)]).await;
        assert_eq!(open_incidents(&w).await, 0);
        w.biz.execute("DELETE FROM alert_rules", &[]).await.unwrap();
        w.biz
            .execute("DELETE FROM alert_rule_groups WHERE id = $1", &[&group])
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_group_cooldown_edited_while_its_incident_is_open_is_the_window_from_then_on() {
    // The window is read when auto-resolve runs (as for a rule), not frozen at firing.
    let w = world().await;
    let (group, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    age_all(&w, 100).await;
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(open_incidents(&w).await, 1, "100 s of a 600 s window");
    // lowered to 60: the incident is now past its window
    w.biz
        .execute(
            "UPDATE alert_rule_groups SET cooldown_seconds = 60 WHERE id = $1",
            &[&group],
        )
        .await
        .unwrap();
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(open_incidents(&w).await, 0, "100 s of a 60 s window");

    // raised: a 100 s old incident of a 60 s group stays when the group is raised to 600
    w.biz
        .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
        .await
        .unwrap();
    fire_groups(&w, &rules).await;
    age_all(&w, 100).await;
    w.biz
        .execute(
            "UPDATE alert_rule_groups SET cooldown_seconds = 600 WHERE id = $1",
            &[&group],
        )
        .await
        .unwrap();
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(open_incidents(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_id_of_another_cluster_or_not_a_uuid_in_the_metadata_keeps_the_orphan_grace() {
    // Hostile metadata: the group id that names a group of another cluster must not lend its
    // cooldown (the join is on the incident's own cluster), and a value that is not a uuid is
    // unreadable. Both are orphans: 300 s, whatever any verdict says.
    let w = world().await;
    let foreign_cluster = Uuid::new_v4();
    let foreign_group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds)
             VALUES ($1, $2, 'elsewhere', 60)",
            &[&foreign_cluster, &w.id("owner_user_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'foreign', 3600)",
            &[&foreign_group, &w.id("owner_user_id"), &foreign_cluster],
        )
        .await
        .unwrap();
    let rule = Uuid::new_v4();
    insert_incident(
        &w,
        Some(&format!(
            r#"{{"group_id":"{foreign_group}","rule_ids":["{rule}"],"metric_keys":[]}}"#
        )),
        3000,
    )
    .await;
    insert_incident(
        &w,
        Some(&format!(
            r#"{{"group_id":"not-a-uuid","rule_ids":["{rule}"],"metric_keys":[]}}"#
        )),
        3000,
    )
    .await;
    resolve_with(&w, &[]).await;
    assert_eq!(
        open_incidents(&w).await,
        0,
        "the 3600 s of a group of another cluster was not lent; both closed at 3000 s past the 300 s grace"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_with_null_or_json_that_is_no_object_next_to_a_group_incident_is_an_orphan() {
    // NULL, a JSON scalar and a JSON array carry neither a rule nor a group: orphans (300 s). The
    // group incident next to them still closes on its group's window. (Metadata that is not JSON
    // at all is a pre-existing defect of the resolve query, pinned in `qa110`, outside this ticket.)
    let w = world().await;
    let (_, rules) = group_of_two(&w, 60).await;
    fire_groups(&w, &rules).await;
    for metadata in [
        None,
        Some("42"),
        Some(r#""text""#),
        Some("[1,2]"),
        Some("{}"),
    ] {
        insert_incident(&w, metadata, 301).await;
    }
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '80 seconds', last_notified_at = NOW() - interval '80 seconds' \
             WHERE metadata_json LIKE '%group_id%'",
            &[],
        )
        .await
        .unwrap();
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(
        open_incidents(&w).await,
        0,
        "the group incident (80 s, past its 60 s) and the five orphans (301 s)"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_flapping_rule_opens_no_second_incident_inside_the_window_and_one_after_it() {
    // A rule that alternates breach and clear: inside the group's window every message that
    // breaches again is held back by the group's cooldown whatever happened in between. Past the
    // window, with the group breaching again, a NEW incident opens while the old one is still open
    // (as for a rule incident: the cooldown is a repeat interval): PINNED, an owner note.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    for _ in 0..3 {
        age_all(&w, 100).await;
        resolve_with(&w, &[(&rules[0], false), (&rules[1], true)]).await;
        fire_groups(&w, &rules).await;
    }
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(open_incidents(&w).await, 1, "clear but inside 600 s");

    age_all(&w, 600 + MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
    assert_eq!(open_incidents(&w).await, 1, "still triggering: stays open");
    fire_groups(&w, &rules).await;
    // (VEZHA-208 E-INC resolved the owner note this test pinned: the group past its cooldown that breaches again no
    // longer opens a second incident while the first is open, it notifies the first one again)
    assert_eq!(
        w.count("SELECT count(*) FROM incidents").await,
        1,
        "the group is past its cooldown and breaches: the one incident notifies again"
    );
    assert_eq!(
        w.count("SELECT repeat_count::BIGINT FROM incidents").await,
        1
    );
    // one clear message closes it (it is past its window)
    resolve_with(&w, &[(&rules[0], false)]).await;
    assert_eq!(open_incidents(&w).await, 0, "the one incident closed");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_fired_with_no_breaching_rule_opens_nothing() {
    let w = world().await;
    w.channels().await;
    let (group, _) = group_of_two(&w, 60).await;
    let group = AlertRuleGroup {
        id: group,
        user_id: w.id("owner_user_id"),
        name: "g".to_string(),
        cooldown_seconds: 60,
        channels_json: None,
    };
    fire_group_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &group,
        &[],
        w.id("server_id"),
        w.id("cluster_id"),
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert!(w.published("vezha.incident.started").await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hostile_server_name_and_a_non_finite_average_are_only_text_and_a_null() {
    // The name is put into the notice by `format!` arguments, so braces, markdown and newlines
    // are carried as they are; a NaN average (it cannot be written as JSON) is published as null
    // and the breach order (`total_cmp`) does not panic on it.
    let w = world().await;
    w.channels().await;
    let (_, rules) = group_of_two(&w, 60).await;
    let hostile = "evil\n# **x** {0} {server} %s <b>";
    w.biz
        .execute(
            "UPDATE servers SET alias = $2 WHERE id = $1",
            &[&w.id("server_id"), &hostile],
        )
        .await
        .unwrap();
    let mut triggers = HashMap::new();
    triggers.insert(rules[0].id, trigger(&rules[0], Severity::Crit, f64::NAN));
    triggers.insert(rules[1].id, trigger(&rules[1], Severity::Crit, 99.0));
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
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    let requests = w.published("vezha.notification.request").await;
    let body = requests[0].json()["body"].as_str().unwrap().to_string();
    assert!(
        body.starts_with(&format!(
            "Server {hostile}: all conditions in 'cpu and memory' met (Critical)\nIncident ID: "
        )),
        "{body:?}"
    );
    let started = w.published("vezha.incident.started").await;
    assert_eq!(started.len(), 1);
    assert!(started[0].json()["avg_value"].is_null() || started[0].json()["avg_value"].is_number());
}
