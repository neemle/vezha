//! VEZHA-208 S11a, decision (a) of the S1c QA: the rule form refuses a metric key the catalog does not offer for
//! alerting (`vezha_domain::alerting_catalog`), and that catalog is held to the agent's own descriptor table by a
//! SOURCE SCAN (the crates are separate trees: `rust-backend/` does not build `agent/`).
//!
//! Plain tier, no database. The scan reads `agent/src/...` next to the backend, as the version test of
//! `mcp_hard_qa_tests.rs` does, and says so and passes when the agent tree is not there (a standalone export of the
//! backend).

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::datetime::test_support::utc;
use crate::{
    AlertRule, ApiError, CreateAlertRuleRequest, UpdateAlertRuleRequest,
    validate_alert_rule_create, validate_alert_rule_update,
};
use vezha_domain::alerting_catalog::{ALERT_CATALOG, DefaultClass};

const NOT_ALERTABLE: u64 = 0x0005_0026;
const NOT_ALERTABLE_TEXT: &str = "metricKey is not offered for alert rules: the agent collects it less often than \
                                  every second and it is not marked alertable";
const COMPARATOR: u64 = 0x0005_0020;
const ORDER: u64 = 0x0005_0025;

/// The keys of the catalog that are not rows of the agent's `HOST_METRICS`: the other one-second collectors (ssl, web
/// statistics, processes) and the licence key the backend injects.
const OTHER_KEYS: [&str; 14] = [
    "ssl.days_until_expiry",
    "web.requests_per_min",
    "web.requests_per_sec",
    "web.error_rate_pct",
    "web.2xx_per_min",
    "web.3xx_per_min",
    "web.4xx_per_min",
    "web.5xx_per_min",
    "proc.cpu_pct",
    "proc.rss_mib",
    "proc.iowait_ticks",
    "proc.read_kib_s",
    "proc.write_kib_s",
    "license.days_until_expiry",
];

// ---------------------------------------------------------------------------------------------------------------
// the rule form
// ---------------------------------------------------------------------------------------------------------------

fn create_body(metric_key: &str) -> Value {
    json!({
        "clusterId": "ignored",
        "metricKey": metric_key,
        "comparator": "Above",
        "warnEnabled": true,
        "warnThreshold": 80,
        "critEnabled": true,
        "critThreshold": 90,
        "cooldownSeconds": 300,
    })
}

fn create_of(body: Value) -> CreateAlertRuleRequest {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("{body}: {error}"))
}

fn update_of(body: Value) -> UpdateAlertRuleRequest {
    serde_json::from_value(body.clone()).unwrap_or_else(|error| panic!("{body}: {error}"))
}

fn stored_on(metric_key: &str) -> AlertRule {
    AlertRule {
        id: uuid::Uuid::from_u128(1),
        user_id: uuid::Uuid::from_u128(2),
        cluster_id: uuid::Uuid::from_u128(3),
        metric_key: metric_key.to_string(),
        dimension_filter_json: None,
        comparator: "Above".to_string(),
        warn_enabled: true,
        warn_threshold: 70,
        crit_enabled: true,
        crit_threshold: 90,
        cooldown_seconds: 300,
        channels_json: None,
        target_user_id: None,
        group_id: None,
        created_at: utc(2026, 1, 1, 0, 0, 0),
    }
}

fn refusal(result: Result<(), ApiError>) -> Option<(u64, String)> {
    result.err().map(|error| {
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        (error.code, error.message)
    })
}

#[test]
fn a_create_on_a_slow_key_is_refused_with_the_one_code_and_text() {
    for key in [
        "load.avg_1m",
        "mem.available_mib",
        "disk.util_pct",
        "net.rx_packets_s",
        "psi.some_pct",
    ] {
        let got = refusal(validate_alert_rule_create(&create_of(create_body(key))));
        assert_eq!(
            got,
            Some((NOT_ALERTABLE, NOT_ALERTABLE_TEXT.to_string())),
            "{key}"
        );
    }
}

#[test]
fn a_create_on_an_opt_in_key_is_refused_too() {
    for key in [
        "mem.hugepages_total",
        "psi.full_pct",
        "sock.in_use",
        "disk.io_errors_s",
    ] {
        let got = refusal(validate_alert_rule_create(&create_of(create_body(key))));
        assert_eq!(got.map(|g| g.0), Some(NOT_ALERTABLE), "{key}");
    }
}

#[test]
fn a_create_on_an_always_key_or_a_key_nobody_knows_is_accepted() {
    for key in [
        "cpu.total_pct",
        "mem.ram_used_mib",
        "ssl.days_until_expiry",
        "web.error_rate_pct",
        "cpu.total",
        "x",
    ] {
        assert_eq!(
            refusal(validate_alert_rule_create(&create_of(create_body(key)))),
            None,
            "{key}"
        );
    }
}

#[test]
fn the_refusal_never_repeats_the_key_it_refuses() {
    let key = "load.avg_1m";
    let (_, text) =
        refusal(validate_alert_rule_create(&create_of(create_body(key)))).expect("refused");
    assert!(!text.contains(key) && !text.contains("load"), "{text}");
}

#[test]
fn the_two_refusals_of_a_metric_key_have_their_codes_and_texts() {
    // the second one (`Unknown`) answers only under a catalog that refuses unknown keys: no request reaches it today
    // (found by plant 205)
    use crate::http::alerts::metric_key_refusal;
    use vezha_domain::alerting_catalog::KeyRefusal;
    for class in [DefaultClass::Slow, DefaultClass::OptIn] {
        let e = metric_key_refusal(KeyRefusal::NotAlertable(class));
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            (e.code, e.message.as_str()),
            (NOT_ALERTABLE, NOT_ALERTABLE_TEXT)
        );
    }
    let e = metric_key_refusal(KeyRefusal::Unknown);
    assert_eq!(e.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        (e.code, e.message.as_str()),
        (
            0x0005_0027,
            "metricKey is not a metric the alert rule catalog knows"
        )
    );
}

#[test]
fn the_other_checks_of_a_create_run_before_the_key_is_looked_at() {
    // a bad comparator on a slow key: the comparator is the answer; a misordered pair of thresholds likewise
    let mut body = create_body("load.avg_1m");
    body["comparator"] = json!("sideways");
    assert_eq!(
        refusal(validate_alert_rule_create(&create_of(body))).map(|g| g.0),
        Some(COMPARATOR)
    );
    let mut body = create_body("load.avg_1m");
    body["warnThreshold"] = json!(95);
    assert_eq!(
        refusal(validate_alert_rule_create(&create_of(body))).map(|g| g.0),
        Some(ORDER)
    );
}

#[test]
fn an_update_that_changes_the_key_to_a_slow_one_is_refused() {
    let rule = stored_on("cpu.total_pct");
    let got = refusal(validate_alert_rule_update(
        &update_of(json!({"metricKey": "load.avg_1m"})),
        &rule,
    ));
    assert_eq!(got, Some((NOT_ALERTABLE, NOT_ALERTABLE_TEXT.to_string())));
}

#[test]
fn an_update_of_a_rule_stored_on_a_slow_key_stays_possible_while_the_key_is_not_changed() {
    let rule = stored_on("load.avg_1m");
    for body in [
        json!({}),
        json!({"warnThreshold": 60}),
        json!({"metricKey": "load.avg_1m", "warnThreshold": 60}),
        json!({"metricKey": "cpu.total_pct"}),
    ] {
        assert_eq!(
            refusal(validate_alert_rule_update(&update_of(body.clone()), &rule)),
            None,
            "{body}"
        );
    }
}

#[test]
fn an_update_to_an_unknown_key_is_accepted_and_the_order_of_the_checks_is_kept() {
    let rule = stored_on("cpu.total_pct");
    assert_eq!(
        refusal(validate_alert_rule_update(
            &update_of(json!({"metricKey": "cpu.total"})),
            &rule
        )),
        None
    );
    let both = json!({"metricKey": "load.avg_1m", "comparator": "sideways"});
    assert_eq!(
        refusal(validate_alert_rule_update(&update_of(both), &rule)).map(|g| g.0),
        Some(COMPARATOR)
    );
}

#[test]
fn the_swagger_document_names_the_new_codes_on_both_routes() {
    let doc: Value = serde_json::from_str(include_str!("swagger.json")).expect("swagger json");
    let text = doc.to_string();
    assert_eq!(
        text.matches("0x00050026").count(),
        2,
        "the create and the update 400 say it"
    );
    assert_eq!(text.matches("0x00050027").count(), 2);
}

// ---------------------------------------------------------------------------------------------------------------
// the runner: which keys learn their cadence
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_runner_gives_a_slow_key_its_cadence_and_every_other_key_the_old_rule() {
    use crate::alert_window::ClusterWindows;
    use vezha_domain::alerting_window::{Sample, SeriesRef};
    let windows = ClusterWindows::new();
    let cluster = uuid::Uuid::from_u128(1);
    let server = uuid::Uuid::from_u128(2);
    // twelve samples of a key whose messages are ten ticks apart, the first one at tick 10
    let averages = |key: &str| {
        (0..12u64)
            .filter(|i| {
                let series = SeriesRef {
                    server_id: server,
                    metric_key: key,
                    dim_hash: "",
                };
                let sample = Sample {
                    value: 1.0,
                    session_id: "s",
                    seq: 10 + i * 10,
                };
                windows.push(cluster, &series, &sample, 10).is_some()
            })
            .count()
    };
    assert_eq!(
        averages("load.avg_1m"),
        10,
        "slow: starts at 10 ticks, averages from the third sample"
    );
    assert_eq!(averages("psi.full_pct"), 10, "opt-in: the same");
    assert_eq!(averages("cpu.total_pct"), 0, "always: the rule of before");
    assert_eq!(averages("cpu.total"), 0, "unknown: the rule of before");
}

#[test]
fn the_runner_keeps_the_one_second_rule_for_every_key_whatever_the_stream() {
    use crate::alert_window::ClusterWindows;
    use vezha_domain::alerting_window::{Sample, SeriesRef};
    let windows = ClusterWindows::new();
    let (cluster, server) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
    let push = |key: &str, seq: u64| {
        let series = SeriesRef {
            server_id: server,
            metric_key: key,
            dim_hash: "",
        };
        let sample = Sample {
            value: 2.0,
            session_id: "s",
            seq,
        };
        windows.push(cluster, &series, &sample, 10)
    };
    // steps of 2, the stream that a learning series turns into averages: an always key and an unknown key stay at none
    let counts: Vec<usize> = ["cpu.total_pct", "mem.used"]
        .iter()
        .map(|key| {
            (0..50u64)
                .filter(|i| push(key, 2 * i + 2).is_some())
                .count()
        })
        .collect();
    assert_eq!(counts, vec![0, 0]);
}

// ---------------------------------------------------------------------------------------------------------------
// the source scan
// ---------------------------------------------------------------------------------------------------------------

fn agent_src(relative: &str) -> Option<String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../agent/src");
    std::fs::read_to_string(root.join(relative)).ok()
}

/// The production part of a source file: what comes before its INLINE test module (`#[cfg(test)]` and `mod name {`).
/// A `#[cfg(test)]` line over `mod name;` only declares a test file and ends nothing (E-CONT: `process/mod.rs` declares
/// its sweep test files before its code, so cutting there left the scan an empty text).
fn production_part(source: &str) -> &str {
    const ATTRIBUTE: &str = "\n#[cfg(test)]\nmod ";
    let mut from = 0;
    while let Some(found) = source[from..].find(ATTRIBUTE) {
        let at = from + found;
        let line = at + "\n#[cfg(test)]\n".len();
        let end = source[line..].find('\n').map_or(source.len(), |e| line + e);
        if source[line..end].trim_end().ends_with('{') {
            return &source[..at];
        }
        from = end;
    }
    source
}

/// What the agent's descriptor table says of a key: `Some(class)` once the table carries the S1c classification, `None`
/// for a row that does not (the table before S1c).
fn descriptor_rows(source: &str) -> BTreeMap<String, Option<DefaultClass>> {
    let mut rows = BTreeMap::new();
    for line in source.lines().filter(|l| l.starts_with("    d(\"")) {
        let literals: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
        let key = literals
            .get(1)
            .expect("a row names its collector and its key")
            .to_string();
        let class = if line.contains(", ALWAYS, ") {
            Some(DefaultClass::Always)
        } else if line.contains(", SLOW, ") {
            Some(DefaultClass::Slow)
        } else if line.contains(", opt_in(") {
            Some(DefaultClass::OptIn)
        } else {
            None
        };
        assert!(
            rows.insert(key.clone(), class).is_none(),
            "the agent table names {key} twice"
        );
    }
    rows
}

/// Every double-quoted text in `source` that starts with `prefix` and is made of key characters.
fn literals_with_prefix(source: &str, prefix: &str) -> Vec<String> {
    let needle = format!("\"{prefix}");
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find(&needle) {
        let tail = &rest[at + 1..];
        let end = tail.find('"').unwrap_or(tail.len());
        let text = &tail[..end];
        if text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
        {
            found.push(text.to_string());
        }
        rest = &rest[at + 1..];
    }
    found
}

#[test]
fn the_catalog_agrees_with_the_agents_descriptor_table() {
    let Some(source) = agent_src("adapters/collectors/descriptors.rs") else {
        eprintln!(
            "the agent tree is not next to the backend (a standalone export): nothing to compare"
        );
        return;
    };
    let rows = descriptor_rows(&source);
    assert!(
        rows.len() >= 100,
        "the scan read only {} rows of the agent table",
        rows.len()
    );
    let host: Vec<_> = ALERT_CATALOG
        .iter()
        .filter(|r| !OTHER_KEYS.contains(&r.key))
        .collect();
    assert_eq!(
        host.len(),
        rows.len(),
        "the catalog has {} host rows, the agent {}",
        host.len(),
        rows.len()
    );
    for (key, class) in &rows {
        let row = host
            .iter()
            .find(|r| r.key == key)
            .unwrap_or_else(|| panic!("the catalog lacks the agent key {key}"));
        if let Some(class) = class {
            assert_eq!(
                row.class, *class,
                "the class of {key} differs from the agent's"
            );
            assert_eq!(row.alertable, *class == DefaultClass::Always, "{key}");
        }
    }
    let classified = rows.values().filter(|c| c.is_some()).count();
    assert!(
        classified == 0 || classified == rows.len(),
        "the agent table is classified for some rows only"
    );
    eprintln!(
        "alert catalog scan: {} host rows, {} (the agent table {} the S1c classification)",
        rows.len(),
        if classified == 0 {
            "key set compared"
        } else {
            "key set and classes compared"
        },
        if classified == 0 {
            "has not yet"
        } else {
            "carries"
        },
    );
}

#[test]
fn the_always_keys_of_the_catalog_are_the_agents_always_keys_once_the_agent_is_classified() {
    let Some(source) = agent_src("adapters/collectors/descriptors.rs") else {
        return;
    };
    let rows = descriptor_rows(&source);
    if rows.values().all(Option::is_none) {
        return; // the agent table of before S1c: every key is sent every second, there is nothing to classify
    }
    let agent_always: Vec<&String> = rows
        .iter()
        .filter(|(_, c)| **c == Some(DefaultClass::Always))
        .map(|(k, _)| k)
        .collect();
    let catalog_always: Vec<&str> = ALERT_CATALOG
        .iter()
        .filter(|r| r.class == DefaultClass::Always && !OTHER_KEYS.contains(&r.key))
        .map(|r| r.key)
        .collect();
    assert_eq!(agent_always.len(), 30);
    assert_eq!(catalog_always.len(), 30);
    for key in agent_always {
        assert!(catalog_always.contains(&key.as_str()), "{key}");
    }
}

#[test]
fn the_other_one_second_keys_are_sent_by_the_collectors_the_catalog_says() {
    let (Some(ssl), Some(web), Some(process), Some(docker)) = (
        agent_src("metrics/ssl.rs"),
        agent_src("adapters/collectors/web.rs"),
        agent_src("process/mod.rs"),
        agent_src("process/container_sweep.rs"),
    ) else {
        eprintln!(
            "the agent tree is not next to the backend (a standalone export): nothing to compare"
        );
        return;
    };
    let catalog = |key: &str| {
        ALERT_CATALOG
            .iter()
            .any(|r| r.key == key && r.class == DefaultClass::Always && r.alertable)
    };
    for (what, source, prefix) in [
        ("ssl", &ssl, "ssl."),
        ("web", &web, "web."),
        ("process", &process, "proc."),
        ("docker", &docker, "proc."),
    ] {
        // the production part of the file: what a test module of the file names is not what the agent sends
        let production = production_part(source);
        let found = literals_with_prefix(production, prefix);
        assert!(!found.is_empty(), "{what}: the scan found no key");
        for key in found {
            assert!(
                catalog(&key),
                "{what}: the agent sends {key} every second and the catalog does not list it"
            );
        }
    }
    // and the other way: every web key of the catalog is sent by the web collector, the ssl key by the ssl scan, the
    // process keys by the process collector
    for key in OTHER_KEYS.iter().filter(|k| k.starts_with("web.")) {
        assert!(web.contains(&format!("\"{key}\"")), "{key}");
    }
    assert!(ssl.contains("\"ssl.days_until_expiry\""));
    for key in OTHER_KEYS.iter().filter(|k| k.starts_with("proc.")) {
        assert!(process.contains(&format!("\"{key}\"")), "{key}");
    }
}

#[test]
fn the_licence_key_is_the_one_the_evaluator_injects() {
    let source = include_str!("alert_eval.rs");
    assert!(source.contains("metric_key: \"license.days_until_expiry\".to_string()"));
    assert!(OTHER_KEYS.contains(&"license.days_until_expiry"));
}

#[test]
fn the_scan_helpers_read_a_row_and_a_literal() {
    let table = [
        "    d(\"cpu\", \"cpu.total_pct\", \"percent\", Gauge, \"cpu\", &[], \"CPU.\", ALWAYS, W_S1),",
        "    d(\"memory\", \"mem.available_mib\", \"mib\", Gauge, \"memory\", &[], \"Mem.\", SLOW, W),",
        "    d(\"memory\", \"mem.huge\", \"count\", Gauge, \"memory\", &[], \"H.\", opt_in(\"huge\"), W),",
        "    d(\"cpu\", \"cpu.core_pct\", \"percent\", Gauge, \"cpu\", &[\"core\"], \"Core.\"),",
    ]
    .join("\n");
    let rows = descriptor_rows(&table);
    assert_eq!(rows.get("cpu.total_pct"), Some(&Some(DefaultClass::Always)));
    assert_eq!(
        rows.get("mem.available_mib"),
        Some(&Some(DefaultClass::Slow))
    );
    assert_eq!(rows.get("mem.huge"), Some(&Some(DefaultClass::OptIn)));
    assert_eq!(rows.get("cpu.core_pct"), Some(&None));
    assert_eq!(rows.len(), 4);
    let text = "a(\"web.requests_per_min\") b(\"web.Bad Key\") c(\"web.x_1\") d(\"webx\")";
    assert_eq!(
        literals_with_prefix(text, "web."),
        vec!["web.requests_per_min".to_string(), "web.x_1".to_string()]
    );
}
