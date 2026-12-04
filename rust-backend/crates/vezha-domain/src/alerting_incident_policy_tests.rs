//! `alerting_incident` against the notification policy engine (VEZHA-208 E-INC, the S9a / S9b contract): the stored
//! key of an incident, the alert key the engine would keep for the same condition, and the identity of the notices
//! of one incident. The evaluator does not feed the engine yet (the cut-over is VEZHA-37); these tests pin what makes the two
//! describe one thing the day it does.
use super::alerting_incident::*;
use crate::notification_policy::{
    AlertKey, Notice, NoticeKind, Severity as PolicySeverity, Target, notice_identity,
};
use uuid::Uuid;

const RULE: &str = "6f1c1e6a-0000-4000-8000-0000000000a1";
const GROUP: &str = "6f1c1e6a-0000-4000-8000-0000000000b2";

fn uuid(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

#[test]
fn the_stored_key_of_an_incident_is_what_the_legacy_reader_finds_in_its_metadata() {
    // the metadata texts are the ones the evaluator writes (`IncidentMetadata`, `GroupIncidentMetadata`)
    let rule = format!(
        r#"{{"rule_id":"{RULE}","metric_key":"cpu.total_pct","avg_value":97.25,"threshold":95,"#
    ) + r#""dim_hash":"0123456789abcdef"}"#;
    let group = format!(
        r#"{{"group_id":"{GROUP}","rule_ids":["{RULE}"],"metric_keys":["cpu.total_pct"]}}"#
    );
    let rule_condition = AlertCondition::Rule {
        rule_id: uuid(RULE),
        dim_hash: "0123456789abcdef",
    };
    let group_condition = AlertCondition::Group {
        group_id: uuid(GROUP),
    };
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&rule)),
        Some(rule_condition.alert_key())
    );
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&group)),
        Some(group_condition.alert_key())
    );
    assert_eq!(AlertCondition::AgentOffline.alert_key(), AGENT_OFFLINE_KEY);
}

#[test]
fn every_condition_of_a_server_is_its_own_alert_of_the_policy_engine() {
    let (cluster, server) = (uuid(RULE), uuid(GROUP));
    let conditions = [
        AlertCondition::Rule {
            rule_id: uuid(RULE),
            dim_hash: "default",
        },
        AlertCondition::Rule {
            rule_id: uuid(RULE),
            dim_hash: "0123456789abcdef",
        },
        AlertCondition::Rule {
            rule_id: uuid(GROUP),
            dim_hash: "default",
        },
        AlertCondition::Group {
            group_id: uuid(RULE),
        },
        AlertCondition::Group {
            group_id: uuid(GROUP),
        },
        AlertCondition::AgentOffline,
    ];
    let keys: Vec<AlertKey> = conditions
        .iter()
        .map(|c| c.policy_key(cluster, server))
        .collect();
    let texts: Vec<String> = conditions.iter().map(AlertCondition::alert_key).collect();
    for i in 0..conditions.len() {
        for j in (i + 1)..conditions.len() {
            assert_ne!(texts[i], texts[j], "{i} {j}");
            assert_ne!(keys[i].dedupe_key(), keys[j].dedupe_key(), "{i} {j}");
        }
    }
    // the engine documents a group as its id in `rule` and an empty dimension; a rule keeps its dimension
    assert_eq!(keys[3].rule, uuid(RULE));
    assert_eq!(keys[3].dim, "");
    assert_eq!(keys[1].dim, "0123456789abcdef");
    assert_eq!((keys[5].cluster, keys[5].server), (cluster, server));
    assert_eq!(keys[5].rule, AGENT_OFFLINE_RULE_ID);
}

#[test]
fn the_offline_rule_id_is_pinned_and_no_generated_rule_id_can_be_it() {
    assert_eq!(
        AGENT_OFFLINE_RULE_ID.to_string(),
        "a6e70ff1-14e0-0000-8000-000000000001"
    );
    // a generated id is a version 4 uuid; this one carries version 0
    assert_eq!(AGENT_OFFLINE_RULE_ID.get_version_num(), 0);
}

fn repeat_notice(condition: &AlertCondition<'_>, step: u32, severity: PolicySeverity) -> Notice {
    Notice {
        kind: NoticeKind::Repeat,
        keys: vec![condition.policy_key(uuid(RULE), uuid(GROUP))],
        severity,
        target: Target::Selection(uuid(RULE)),
        route: None,
        step,
        opened_at: 1_800_000_000,
    }
}

#[test]
fn the_re_notifications_of_one_incident_are_distinct_notices_for_the_receiver() {
    // one incident is one alert episode (one `opened_at`): its first notice is an Alert, each re-notification a Repeat
    // whose step is the repeat count, so no two of them share an identity, and a raise of the severity (which the
    // incident takes silently and the next notice carries) is a new identity too.
    let condition = AlertCondition::Rule {
        rule_id: uuid(RULE),
        dim_hash: "default",
    };
    let mut seen = std::collections::BTreeSet::new();
    let alert = Notice {
        kind: NoticeKind::Alert,
        ..repeat_notice(&condition, 0, PolicySeverity::Warning)
    };
    assert!(seen.insert(notice_identity(&alert)));
    for step in 1..=5 {
        let warning = notice_identity(&repeat_notice(&condition, step, PolicySeverity::Warning));
        let critical = notice_identity(&repeat_notice(&condition, step, PolicySeverity::Critical));
        assert!(seen.insert(warning), "repeat {step}");
        assert!(seen.insert(critical), "repeat {step} critical");
    }
    // the same notice evaluated twice is the same identity (a receiver deduplicates on it)
    assert_eq!(
        notice_identity(&repeat_notice(&condition, 2, PolicySeverity::Warning)),
        notice_identity(&repeat_notice(&condition, 2, PolicySeverity::Warning))
    );
    // and the offline condition never shares an identity with a rule's
    let offline = AlertCondition::AgentOffline;
    assert!(seen.insert(notice_identity(&repeat_notice(
        &offline,
        1,
        PolicySeverity::Critical
    ))));
}
