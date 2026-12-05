//! Tests of `alerting_incident` (VEZHA-208 E-INC): the alert keys, the legacy key reader the migration mirrors, the
//! re-notification rule, the offline rule and the bounded database-failure text. No clock: every time is an argument.
use super::alerting_incident::*;
use crate::alerting::Severity;
use uuid::Uuid;

const RULE: &str = "6f1c1e6a-0000-4000-8000-0000000000a1";
const GROUP: &str = "6f1c1e6a-0000-4000-8000-0000000000b2";

fn uuid(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

#[test]
fn the_keys_name_the_condition_and_only_the_condition() {
    assert_eq!(
        rule_alert_key(uuid(RULE), "default"),
        format!("rule:{RULE}:default")
    );
    assert_eq!(group_alert_key(uuid(GROUP)), format!("group:{GROUP}"));
    assert_eq!(AGENT_OFFLINE_KEY, "agent-offline");
    // a rule's two dimensions are two conditions; a rule and a group of the same id text are two conditions
    assert_ne!(
        rule_alert_key(uuid(RULE), "aaaa"),
        rule_alert_key(uuid(RULE), "bbbb")
    );
    assert_ne!(rule_alert_key(uuid(RULE), ""), group_alert_key(uuid(RULE)));
}

#[test]
fn a_legacy_rule_incident_reads_its_rule_and_dimension() {
    let meta = format!(
        r#"{{"rule_id":"{RULE}","metric_key":"cpu","avg_value":1.5,"threshold":80,"dim_hash":"0123456789abcdef"}}"#
    );
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&meta)),
        Some(format!("rule:{RULE}:0123456789abcdef"))
    );
}

#[test]
fn a_legacy_incident_without_a_dimension_holds_the_default_one() {
    let meta = format!(r#"{{"rule_id":"{RULE}"}}"#);
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&meta)),
        Some(format!("rule:{RULE}:default"))
    );
    // a dimension that is not text is no dimension
    let meta = format!(r#"{{"rule_id":"{RULE}","dim_hash":7}}"#);
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&meta)),
        Some(format!("rule:{RULE}:default"))
    );
}

#[test]
fn a_legacy_group_incident_reads_its_group_and_the_group_wins() {
    let meta = format!(r#"{{"group_id":"{GROUP}","rule_ids":["{RULE}"],"metric_keys":["cpu"]}}"#);
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&meta)),
        Some(format!("group:{GROUP}"))
    );
    let both = format!(r#"{{"group_id":"{GROUP}","rule_id":"{RULE}"}}"#);
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&both)),
        Some(format!("group:{GROUP}"))
    );
}

#[test]
fn the_uuid_in_a_key_is_the_canonical_lower_case_form() {
    let upper = format!(r#"{{"rule_id":"{}"}}"#, RULE.to_uppercase());
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&upper)),
        Some(format!("rule:{RULE}:default"))
    );
}

#[test]
fn an_incident_that_cannot_be_read_has_no_key() {
    let hyphenless = format!(r#"{{"rule_id":"{}"}}"#, RULE.replace('-', ""));
    let braced = format!(r#"{{"rule_id":"{{{RULE}}}"}}"#);
    let urn = format!(r#"{{"rule_id":"urn:uuid:{RULE}"}}"#);
    let cases: Vec<(&str, Option<&str>)> = vec![
        ("MetricAlert", None),
        ("MetricAlert", Some("")),
        ("MetricAlert", Some("not json")),
        ("MetricAlert", Some("[]")),
        ("MetricAlert", Some("{}")),
        ("MetricAlert", Some(r#"{"rule_id":5}"#)),
        ("MetricAlert", Some(r#"{"rule_id":"nope"}"#)),
        ("MetricAlert", Some(&hyphenless)),
        ("MetricAlert", Some(&braced)),
        ("MetricAlert", Some(&urn)),
        (
            "Connectivity",
            Some(r#"{"rule_id":"6f1c1e6a-0000-4000-8000-0000000000a1"}"#),
        ),
        ("LicenseExpiry", None),
    ];
    for (kind, meta) in cases {
        assert_eq!(legacy_alert_key(kind, meta), None, "{kind} {meta:?}");
    }
}

#[test]
fn a_bad_group_id_falls_back_to_the_rule() {
    let meta = format!(r#"{{"group_id":"x","rule_id":"{RULE}"}}"#);
    assert_eq!(
        legacy_alert_key("MetricAlert", Some(&meta)),
        Some(format!("rule:{RULE}:default"))
    );
}

#[test]
fn an_incident_notifies_again_exactly_at_its_window_and_not_before() {
    // the window is the cooldown, at least sixty seconds
    assert!(!is_renotify_due(299.999, 300, false));
    assert!(is_renotify_due(300.0, 300, false));
    assert!(is_renotify_due(10_000.0, 300, false));
    assert!(!is_renotify_due(59.0, 10, false), "10 s is raised to 60 s");
    assert!(is_renotify_due(60.0, 10, false));
    assert!(
        !is_renotify_due(59.9, -5, false),
        "a negative cooldown is the minimum"
    );
    assert!(is_renotify_due(60.0, i32::MIN, false));
    assert!(!is_renotify_due(0.0, 300, false));
}

#[test]
fn an_acknowledged_incident_never_notifies_again() {
    assert!(!is_renotify_due(1.0e9, 300, true));
    assert!(!is_renotify_due(f64::INFINITY, 60, true));
}

#[test]
fn a_clock_that_runs_backwards_or_gives_nan_is_never_due() {
    assert!(!is_renotify_due(-5.0, 300, false));
    assert!(!is_renotify_due(f64::NAN, 300, false));
}

#[test]
fn the_severity_only_rises_to_critical() {
    assert!(raises_severity("Warning", Severity::Crit));
    assert!(!raises_severity("Critical", Severity::Crit));
    assert!(!raises_severity("Critical", Severity::Warn));
    assert!(!raises_severity("Warning", Severity::Warn));
    // a stored text that is neither is raised by a critical breach and never by a warning
    assert!(raises_severity("", Severity::Crit));
    assert!(!raises_severity("", Severity::Warn));
}

const T0: i64 = 1_800_000_000;

#[test]
fn an_agent_is_offline_exactly_when_the_threshold_has_passed() {
    // the cluster's own definition of online: seen within the threshold; offline from the threshold on
    assert!(!is_agent_offline(Some(T0 - 119), T0, 120, false));
    assert!(is_agent_offline(Some(T0 - 120), T0, 120, false));
    assert!(is_agent_offline(Some(T0 - 100_000), T0, 120, false));
    assert!(!is_agent_offline(Some(T0), T0, 120, false));
}

#[test]
fn a_server_that_was_never_seen_or_is_paused_is_not_offline() {
    assert!(!is_agent_offline(None, T0, 120, false));
    assert!(!is_agent_offline(Some(T0 - 100_000), T0, 120, true));
    assert!(!is_agent_offline(None, T0, 120, true));
}

#[test]
fn a_small_stored_threshold_is_raised_to_two_presence_beats() {
    assert_eq!(MIN_OFFLINE_SECS, 60);
    assert_eq!(effective_offline_secs(0), 60);
    assert_eq!(effective_offline_secs(-30), 60);
    assert_eq!(effective_offline_secs(59), 60);
    assert_eq!(effective_offline_secs(60), 60);
    assert_eq!(effective_offline_secs(600), 600);
    assert!(!is_agent_offline(Some(T0 - 59), T0, 1, false));
    assert!(is_agent_offline(Some(T0 - 60), T0, 1, false));
}

#[test]
fn a_last_seen_in_the_future_is_not_offline_and_extremes_do_not_wrap() {
    assert!(!is_agent_offline(Some(T0 + 10), T0, 120, false));
    assert!(!is_agent_offline(Some(i64::MAX), i64::MIN, i32::MAX, false));
    assert!(is_agent_offline(Some(i64::MIN), i64::MAX, 120, false));
    assert!(!is_agent_offline(Some(T0), T0, i32::MAX, false));
}

#[test]
fn the_offline_event_names_the_silence_and_the_threshold() {
    assert_eq!(
        offline_event_message(130, 120),
        "No heartbeat from the agent for 130 s (offline after 120 s)"
    );
    assert_eq!(
        offline_event_message(-4, 5),
        "No heartbeat from the agent for 0 s (offline after 60 s)"
    );
}

#[test]
fn a_failure_text_has_the_state_the_constraint_and_a_bounded_message() {
    let text = describe_db_failure(
        Some("23505"),
        Some("duplicate key value violates unique constraint \"idx_incidents_one_open_per_alert\""),
        Some("idx_incidents_one_open_per_alert"),
    );
    assert_eq!(
        text,
        "sqlstate=23505 constraint=idx_incidents_one_open_per_alert \
         message=duplicate key value violates unique constraint \"idx_incidents_one_open_per_alert\""
    );
}

#[test]
fn a_failure_text_is_bounded_and_has_no_control_character() {
    let long = "x".repeat(10_000);
    let text = describe_db_failure(Some("XX000"), Some(&long), Some(&long));
    assert!(
        text.chars().count()
            <= "sqlstate=XX000 constraint=".len()
                + 63
                + " message=".len()
                + DB_FAILURE_MESSAGE_CHARS
    );
    let nasty = describe_db_failure(Some("22P02"), Some("a\nb\r\tc\u{0}d\u{1b}[31m"), None);
    assert!(!nasty.chars().any(char::is_control), "{nasty:?}");
    assert!(nasty.starts_with("sqlstate=22P02 message=a b"));
}

#[test]
fn a_state_that_is_not_five_characters_of_the_alphabet_is_a_question_mark() {
    for state in ["", "2350", "235050", "2350a", "23 05", "ÄÄÄÄÄ"] {
        assert_eq!(
            describe_db_failure(Some(state), None, None),
            "sqlstate=?",
            "{state:?}"
        );
    }
    assert_eq!(describe_db_failure(None, None, None), "sqlstate=?");
}

#[test]
fn a_failure_text_never_carries_a_multibyte_cut() {
    // 160 two-byte characters: the cut is on a character, never inside one
    let text = describe_db_failure(Some("23505"), Some(&"é".repeat(500)), None);
    assert_eq!(text.matches('é').count(), DB_FAILURE_MESSAGE_CHARS);
    let odd = describe_db_failure(Some("23505"), None, Some("bad name;DROP"));
    assert_eq!(odd, "sqlstate=23505 constraint=bad?name?DROP");
}

#[test]
fn a_re_notification_and_a_quiet_raise_are_two_different_events() {
    assert_eq!(
        touch_event(true, "avg=99.50, threshold=95", 3, "Critical"),
        (
            "AlertRepeated",
            "Still breaching: avg=99.50, threshold=95; notified again (repeat 3, severity Critical)".to_string()
        )
    );
    assert_eq!(
        touch_event(false, "avg=97.00, threshold=95", 0, "Critical"),
        (
            "SeverityRaised",
            "Severity raised to Critical: avg=97.00, threshold=95".to_string()
        )
    );
}
