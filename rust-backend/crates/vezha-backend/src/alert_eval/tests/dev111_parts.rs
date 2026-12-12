//! VEZHA-111: the parts the group incident is made of (metadata, the one publisher and the one
//! server name, the samples, the incidents that keep the orphan grace) and the guards that keep
//! the group path from growing a second copy of the rule path. The behaviour as a whole is
//! `dev111`; these tests use the new functions of the evaluator, so they exist only on the fix.
//!
//! A child module of the evaluator tests.

use super::dev111::{
    MARGIN_SECS, age_all, fire_groups, group_of_two, open_incidents, resolve_with,
};
use super::*;

fn stored_by_vezha_111(group: Uuid, rules: &[Uuid], metrics: &[&str]) -> String {
    serde_json::to_string(&GroupIncidentMetadata {
        group_id: group.to_string(),
        rule_ids: rules.iter().map(Uuid::to_string).collect(),
        metric_keys: metrics.iter().map(|m| (*m).to_string()).collect(),
    })
    .unwrap()
}

#[test]
fn a_group_incident_is_read_back_from_what_it_stores() {
    let (group, a, b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let stored = stored_by_vezha_111(group, &[a, b], &["cpu.total", "mem.used_pct"]);
    assert_eq!(
        GroupIncidentRef::parse(Some(&stored)),
        Some(GroupIncidentRef {
            group_id: group,
            rule_ids: vec![a, b],
            metric_keys: vec!["cpu.total".to_string(), "mem.used_pct".to_string()],
        })
    );
}

#[test]
fn only_an_incident_written_by_vezha_111_follows_its_group() {
    let (group, rule) = (Uuid::new_v4(), Uuid::new_v4());
    let read = |text: Option<&str>| GroupIncidentRef::parse(text);
    // stored before VEZHA-111: the group id alone (no backfill: it keeps the orphan grace)
    assert_eq!(read(Some(&format!(r#"{{"group_id":"{group}"}}"#))), None);
    // no rules in it: nothing to evaluate
    assert_eq!(
        read(Some(&format!(
            r#"{{"group_id":"{group}","rule_ids":[],"metric_keys":[]}}"#
        ))),
        None
    );
    // a rule incident, whatever else it carries
    assert_eq!(
        read(Some(&format!(
            r#"{{"rule_id":"{rule}","group_id":"{group}","rule_ids":["{rule}"]}}"#
        ))),
        None
    );
    // not readable, or not what it says it is
    assert_eq!(read(None), None);
    assert_eq!(read(Some("")), None);
    assert_eq!(read(Some("not json")), None);
    assert_eq!(read(Some(r#"{"group_id":"x","rule_ids":["y"]}"#)), None);
    assert_eq!(
        read(Some(&format!(
            r#"{{"group_id":"{group}","rule_ids":["{rule}","nope"]}}"#
        ))),
        None
    );
    assert_eq!(
        read(Some(&format!(
            r#"{{"group_id":"{group}","rule_ids":"{rule}"}}"#
        ))),
        None
    );
}

#[test]
fn a_group_is_clear_when_one_of_its_rules_was_evaluated_and_is_clear_and_never_otherwise() {
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let verdicts = |entries: &[(Uuid, &str, bool)]| {
        let mut v = Verdicts::default();
        for (rule, dim, breached) in entries {
            v.record(*rule, dim, *breached);
        }
        v
    };
    // both breach: the group still triggers
    assert!(!verdicts(&[(a, "x", true), (b, "x", true)]).group_is_clear(&[a, b]));
    // nothing evaluated, or only a breach: indeterminate
    assert!(!Verdicts::default().group_is_clear(&[a, b]));
    assert!(!verdicts(&[(a, "x", true)]).group_is_clear(&[a, b]));
    // one clear rule is enough, evaluated or not the other
    assert!(verdicts(&[(a, "x", true), (b, "x", false)]).group_is_clear(&[a, b]));
    assert!(verdicts(&[(b, "x", false)]).group_is_clear(&[a, b]));
    // a rule clear on one label set and breaching on another is not clear (as for a rule incident)
    assert!(!verdicts(&[(a, "x", false), (a, "y", true)]).group_is_clear(&[a]));
    // the verdicts of a rule that is not part of the condition do not count
    assert!(!verdicts(&[(b, "x", false)]).group_is_clear(&[a]));
    // no rule at all: the caller decides (`group_condition_is_clear`), never a verdict
    assert!(!Verdicts::default().group_is_clear(&[]));
}

#[test]
fn the_group_path_reuses_the_code_of_the_rule_path() {
    let src = include_str!("../../alert_eval.rs");
    let body = |signature: &str| {
        let start = src.find(signature).unwrap_or_else(|| panic!("{signature}"));
        let rest = &src[start + signature.len()..];
        let end = ["\nasync fn ", "\nfn ", "\nstruct ", "\n#[cfg(test)]"]
            .iter()
            .filter_map(|next| rest.find(next))
            .min()
            .unwrap_or(rest.len());
        &rest[..end]
    };
    // E-INC-3 (QF-7): `fire_group_incident` was cut into three functions (the facts are `GroupBreach`'s, the two
    // announcements are `group_repeat_notice` and `announce_group_incident`): the path of a group is the text of the
    // three together; the rule path is still the one function
    let group_path = || {
        [
            "async fn fire_group_incident(",
            "async fn group_repeat_notice(",
            "async fn announce_group_incident(",
        ]
        .iter()
        .map(|signature| body(signature))
        .collect::<String>()
    };
    for shared in [
        "publish_incident_started(",
        "server_display_name(",
        "send_notification_requests(",
        "open_or_renotify(",
    ] {
        assert!(
            body("async fn fire_incident(").contains(shared),
            "fire_incident does not go through {shared}"
        );
        assert!(
            group_path().contains(shared),
            "the group path does not go through {shared}"
        );
    }
    assert!(
        body("async fn fire_group_incident(").contains("open_or_renotify("),
        "the group firing still goes through open_or_renotify"
    );
    for signature in ["async fn fire_incident(", "async fn fire_group_incident("] {
        assert!(
            body(signature).contains("copy_metric_snapshots(")
                || body(signature).contains("copy_group_snapshots("),
            "{signature} copies no samples"
        );
    }
    assert!(body("async fn copy_group_snapshots(").contains("copy_metric_snapshots("));
    // the subject and the server name are written once each, in their functions
    let code: String = src
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    // (O1b: the subject is the registry's; the ONE place that publishes the event is `publish_incident_started`, which the rule path and
    // the group path share)
    assert_eq!(
        code.matches("nats_calls::publish_incident_started(")
            .count(),
        1
    );
    assert_eq!(code.matches("COALESCE(NULLIF(alias, '')").count(), 1);
    assert!(
        body("async fn publish_incident_started(")
            .contains("nats_calls::publish_incident_started(")
    );
    assert!(body("async fn server_display_name(").contains("COALESCE(NULLIF(alias, '')"));
    // the window of a group incident is asked of the one resolve function, with the group's
    // cooldown standing in for the rule's
    // E-INC-3 (QF-7): the window moved with the row's facts to `ActiveIncident::past_window` (alert_eval/stored.rs);
    // `resolve_stale_incidents` asks it, once per incident, before anything else
    let resolve = body("async fn resolve_stale_incidents(");
    assert!(resolve.contains("incident.past_window()"));
    let stored = include_str!("../stored.rs");
    assert!(stored.contains("is_past_resolve_window(age_secs, rule_cooldown.or(group_cooldown))"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_stored_before_vezha_111_keeps_the_orphan_grace_whatever_its_group_cooldown()
 {
    // No backfill, no change of what is already stored: the row with the group id alone is an
    // orphan (300 s, the verdicts irrelevant) although its group exists and holds 600 s.
    let w = world().await;
    let (group, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    w.biz
        .execute(
            "UPDATE incidents SET metadata_json = $1",
            &[&format!(r#"{{"group_id":"{group}"}}"#)],
        )
        .await
        .unwrap();
    age_all(&w, 300 - MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
    assert_eq!(open_incidents(&w).await, 1, "280 s is inside the grace");
    age_all(&w, 300 + MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
    assert_eq!(
        open_incidents(&w).await,
        0,
        "320 s is past it, with the group breaching and 280 s short of its own cooldown"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_whose_rules_or_group_are_gone_closes_once_past_its_window() {
    // Nothing is left to be indeterminate about: no verdict is asked. A deleted group takes its
    // window with it (the orphan grace); deleted rules leave the group's own.
    let w = world().await;
    let (_, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    // rules deleted, group kept: 600 s
    w.biz.execute("DELETE FROM alert_rules", &[]).await.unwrap();
    age_all(&w, 600 - MARGIN_SECS).await;
    resolve_with(&w, &[]).await;
    assert_eq!(open_incidents(&w).await, 1, "580 s of the group's 600 s");
    age_all(&w, 600 + MARGIN_SECS).await;
    resolve_with(&w, &[]).await;
    assert_eq!(open_incidents(&w).await, 0, "620 s");

    // group deleted too (its rules are detached by the API): the orphan grace
    w.biz
        .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
        .await
        .unwrap();
    let (_, rules) = group_of_two(&w, 600).await;
    fire_groups(&w, &rules).await;
    w.biz
        .batch_execute("UPDATE alert_rules SET group_id = NULL; DELETE FROM alert_rule_groups;")
        .await
        .unwrap();
    age_all(&w, 300 - MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
    assert_eq!(open_incidents(&w).await, 1, "280 s");
    age_all(&w, 300 + MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[0], true), (&rules[1], true)]).await;
    assert_eq!(open_incidents(&w).await, 0, "320 s");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_copies_the_samples_of_the_metrics_of_its_rules() {
    // Before: nothing was copied, so the metrics route had no row to answer.
    let w = world().await;
    let web = w.id("server_id");
    let (_, rules) = group_of_two(&w, 600).await;
    w.samples(&[
        (web, "cpu.total", 91.0, 100.0),
        (web, "cpu.total", 99.0, 10.0),
        (web, "mem.used_pct", 85.0, 10.0),
        (web, "load.1m", 5.0, 10.0),
        (web, "cpu.total", 12.0, 3600.0),
        (w.id("db_server_id"), "cpu.total", 77.0, 10.0),
    ])
    .await;
    fire_groups(&w, &rules).await;
    let copied = w
        .biz
        .query(
            "SELECT metric_key, metric_value FROM incident_metric_snapshots \
             ORDER BY metric_key, metric_value",
            &[],
        )
        .await
        .unwrap();
    let copied: Vec<(String, f64)> = copied
        .iter()
        .map(|r| (r.get("metric_key"), r.get("metric_value")))
        .collect();
    assert_eq!(
        copied,
        [
            ("cpu.total".to_string(), 91.0),
            ("cpu.total".to_string(), 99.0),
            ("mem.used_pct".to_string(), 85.0),
        ],
        "the two metrics of the group's rules, inside the window, of this server only"
    );

    // resolved: the samples that came after it are copied as for a rule incident
    w.samples(&[(web, "mem.used_pct", 40.0, 1.0)]).await;
    age_all(&w, 600 + MARGIN_SECS).await;
    resolve_with(&w, &[(&rules[1], false)]).await;
    assert_eq!(open_incidents(&w).await, 0);
    assert_eq!(
        w.count("SELECT count(*) FROM incident_metric_snapshots WHERE metric_value = 40")
            .await,
        1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_that_could_not_be_stored_publishes_and_notifies_nothing() {
    // Before, the insert result was dropped and the incident.started that did not exist was
    // the least of it: the notification named an incident that was not there. As a rule
    // incident (`fire_incident` returns on the error), nothing follows the failed insert.
    let w = world().await;
    w.channels().await;
    let (_, rules) = group_of_two(&w, 600).await;
    let group = AlertRuleGroup {
        id: Uuid::new_v4(),
        user_id: w.id("owner_user_id"),
        name: "g".to_string(),
        cooldown_seconds: 600,
        channels_json: None,
    };
    let breach = trigger(&rules[0], Severity::Crit, 99.0);
    // a cluster that does not exist: the foreign key refuses the row
    fire_group_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        &group,
        &[&breach],
        w.id("server_id"),
        Uuid::new_v4(),
    )
    .await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    assert!(w.published("vezha.incident.started").await.is_empty());
    assert!(w.published("vezha.notification.request").await.is_empty());
}
