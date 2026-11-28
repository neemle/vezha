//! VEZHA-34 D3b QA: the real create and update handlers, end to end, on a corpus of raw request bodies, compared with
//! what the handlers answered BEFORE the move.
//!
//! The transcript of this file (one line per request: the status, the code and text of a refusal or the stored
//! fields of an accepted rule, and for an update the rule read back afterwards) was measured on main `f4326ff5`
//! (the old inline create checks, the old validators in the backend) and its FNV-1a fingerprint is pinned below; the
//! tests print the whole transcript (`--nocapture`) so a difference can be diffed line by line between two trees.
//! The file names only what exists on both trees (`World`, `body`, the harness), so it compiles on `f4326ff5` as
//! well; the module declaration in `alert_rule_validation_tests.rs` is the one line it needs.
//!
//! What it covers beyond the existing database tests: the accept and reject set of the two JSON bodies through the
//! real extractor (missing fields, `null`, wrong types, unknown and misspelt fields, duplicate keys, malformed
//! JSON, numbers past `i32`), every comparator class, the cooldown edges, and the update merged with stored rules in
//! every flag state (a legacy rule with an unknown comparator, a cooldown of 0 and misordered thresholds
//! included), with the stored rule read back after each request (a refusal must change nothing, an acceptance must
//! store exactly the merged values).

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{TestRequest, TokenSpec, World, body, database_world, next_client_ip};

const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain(std::iter::once(b'\n')) {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

/// The part of an answer that must not change: the status, and the code and text of a refusal or the stored fields
/// of an accepted rule (no id, no time).
fn render(status: StatusCode, text: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(text).ok();
    match parsed {
        Some(Value::Object(mut map)) if status.is_success() => {
            for key in ["id", "userId", "clusterId", "createdAt"] {
                map.remove(key);
            }
            format!("{} {}", status.as_u16(), Value::Object(map))
        }
        Some(Value::Object(map)) => format!(
            "{} {} {}",
            status.as_u16(),
            map.get("code").map(|c| c.to_string()).unwrap_or_default(),
            map.get("error").map(|c| c.to_string()).unwrap_or_default()
        ),
        _ => format!("{} {}", status.as_u16(), text.trim()),
    }
}

async fn raw(w: &World, token: &str, method: &str, path: &str, raw_body: &str) -> String {
    let response = w
        .app
        .fetch(
            TestRequest::new(method, path)
                .client_ip(&next_client_ip())
                .bearer(token)
                .json_body(raw_body),
        )
        .await;
    render(response.status, &response.text())
}

fn edit(f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    body(f).to_string()
}

/// The create corpus: `(label, raw body)`.
fn create_corpus() -> Vec<(String, String)> {
    let mut cases: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, raw: String| cases.push((label.to_string(), raw));

    add("the usual rule", edit(|_| {}));
    for comparator in [
        "Above",
        "above",
        "Below",
        "below",
        "ABOVE",
        "Below ",
        " above",
        "",
        ">",
        "\u{410}bove",
        "Above\u{200b}",
        "be\u{0308}low",
        "\u{1f4a5}",
    ] {
        add(
            &format!("comparator {comparator:?}"),
            edit(|b| {
                b.insert("comparator".into(), json!(comparator));
                if comparator.to_lowercase().starts_with("below") {
                    b.insert("warnThreshold".into(), json!(30));
                    b.insert("critThreshold".into(), json!(10));
                }
            }),
        );
    }
    add(
        "comparator absent",
        edit(|b| {
            b.remove("comparator");
        }),
    );
    add(
        "comparator null",
        edit(|b| {
            b.insert("comparator".into(), Value::Null);
        }),
    );
    add(
        "comparator number",
        edit(|b| {
            b.insert("comparator".into(), json!(5));
        }),
    );
    add(
        "comparator array",
        edit(|b| {
            b.insert("comparator".into(), json!(["Above"]));
        }),
    );
    for cooldown in [
        json!(null),
        json!(0),
        json!(1),
        json!(59),
        json!(86400),
        json!(86401),
        json!(-1),
        json!(2147483647),
        json!(2147483648_i64),
        json!(-2147483648_i64),
        json!(-2147483649_i64),
        json!("60"),
        json!(60.0),
        json!(60.5),
        json!(1e3),
        json!(true),
        json!([60]),
    ] {
        add(
            &format!("cooldown {cooldown}"),
            edit(|b| {
                b.insert("cooldownSeconds".into(), cooldown.clone());
            }),
        );
    }
    add(
        "cooldown absent",
        edit(|b| {
            b.remove("cooldownSeconds");
        }),
    );
    // the levels
    for (warn_enabled, warn_threshold, crit_enabled, crit_threshold) in [
        (json!(true), json!(70), json!(true), json!(90)),
        (json!(true), json!(90), json!(true), json!(70)),
        (json!(true), json!(80), json!(true), json!(80)),
        (json!(true), json!(null), json!(true), json!(90)),
        (json!(true), json!(70), json!(true), json!(null)),
        (json!(true), json!(null), json!(true), json!(null)),
        (json!(false), json!(null), json!(false), json!(null)),
        (json!(false), json!(90), json!(true), json!(70)),
        (json!(true), json!(90), json!(false), json!(70)),
        (json!(true), json!(0), json!(true), json!(0)),
        (json!(true), json!(-5), json!(true), json!(-1)),
        (json!(true), json!(-1), json!(true), json!(-5)),
        (json!(true), json!(i32::MAX), json!(true), json!(i32::MAX)),
        (json!(true), json!(i32::MIN), json!(true), json!(i32::MAX)),
        (json!(true), json!(i32::MAX), json!(true), json!(i32::MIN)),
        (json!(true), json!(2147483648_i64), json!(true), json!(90)),
        (json!(true), json!("70"), json!(true), json!(90)),
        (json!(true), json!(70.5), json!(true), json!(90)),
        (json!(true), json!(70.0), json!(true), json!(90)),
        (json!(true), json!(true), json!(true), json!(90)),
        (json!("true"), json!(70), json!(true), json!(90)),
        (json!(1), json!(70), json!(true), json!(90)),
        (json!(null), json!(70), json!(true), json!(90)),
        (json!(true), json!(70), json!(null), json!(90)),
    ] {
        add(
            &format!("levels {warn_enabled} {warn_threshold} / {crit_enabled} {crit_threshold}"),
            edit(|b| {
                b.insert("warnEnabled".into(), warn_enabled.clone());
                b.insert("warnThreshold".into(), warn_threshold.clone());
                b.insert("critEnabled".into(), crit_enabled.clone());
                b.insert("critThreshold".into(), crit_threshold.clone());
            }),
        );
    }
    for (comparator, warn, crit) in [
        ("Below", 30, 10),
        ("Below", 10, 30),
        ("Below", 20, 20),
        ("below", 5, 5),
    ] {
        add(
            &format!("{comparator} {warn} {crit}"),
            edit(|b| {
                b.insert("comparator".into(), json!(comparator));
                b.insert("warnThreshold".into(), json!(warn));
                b.insert("critThreshold".into(), json!(crit));
            }),
        );
    }
    for key in [
        "warnEnabled",
        "warnThreshold",
        "critEnabled",
        "critThreshold",
        "metricKey",
        "clusterId",
    ] {
        add(
            &format!("{key} absent"),
            edit(|b| {
                b.remove(key);
            }),
        );
    }
    // several rules broken at once
    add(
        "bad comparator + cooldown 0 + no threshold",
        edit(|b| {
            b.insert("comparator".into(), json!("sideways"));
            b.insert("cooldownSeconds".into(), json!(0));
            b.remove("warnThreshold");
        }),
    );
    add(
        "cooldown 0 + no warn threshold + misordered crit",
        edit(|b| {
            b.insert("cooldownSeconds".into(), json!(0));
            b.remove("warnThreshold");
            b.insert("critThreshold".into(), json!(10));
        }),
    );
    add(
        "no crit threshold + no warn threshold",
        edit(|b| {
            b.remove("warnThreshold");
            b.remove("critThreshold");
        }),
    );
    add(
        "bad filter + bad comparator",
        edit(|b| {
            b.insert("dimensionFilterJson".into(), json!("not json"));
            b.insert("comparator".into(), json!("sideways"));
        }),
    );
    add(
        "bad filter + misordered",
        edit(|b| {
            b.insert("dimensionFilterJson".into(), json!("[]"));
            b.insert("warnThreshold".into(), json!(95));
        }),
    );
    add(
        "misordered + cooldown 86401",
        edit(|b| {
            b.insert("cooldownSeconds".into(), json!(86401));
            b.insert("warnThreshold".into(), json!(95));
        }),
    );
    // the filter
    for filter in [
        json!(null),
        json!(""),
        json!("{}"),
        json!(r#"{"mount":"/"}"#),
        json!("not json"),
        json!(5),
        json!(r#"{"a":"1","a":"2"}"#),
    ] {
        add(
            &format!("filter {filter}"),
            edit(|b| {
                b.insert("dimensionFilterJson".into(), filter.clone());
            }),
        );
    }
    // fields that are not the validators' but ride in the same body
    add(
        "unknown field",
        edit(|b| {
            b.insert("extra".into(), json!(1));
        }),
    );
    add(
        "misspelt threshold",
        edit(|b| {
            b.remove("warnThreshold");
            b.insert("warnThreshhold".into(), json!(70));
        }),
    );
    add(
        "snake case keys",
        edit(|b| {
            let value = b.remove("warnEnabled").unwrap();
            b.insert("warn_enabled".into(), value);
        }),
    );
    add(
        "upper case key",
        edit(|b| {
            let value = b.remove("comparator").unwrap();
            b.insert("Comparator".into(), value);
        }),
    );
    add(
        "group id not a uuid",
        edit(|b| {
            b.insert("groupId".into(), json!("nope"));
        }),
    );
    add(
        "target user not a uuid",
        edit(|b| {
            b.insert("targetUserId".into(), json!("nope"));
        }),
    );
    add(
        "channels null",
        edit(|b| {
            b.insert("channelsJson".into(), Value::Null);
        }),
    );
    // raw texts
    add("duplicate cooldown key", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":true,"critThreshold":90,"cooldownSeconds":0,"cooldownSeconds":600}"#.to_string());
    add("duplicate comparator key", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"sideways","comparator":"Above","warnEnabled":true,"warnThreshold":70,"critEnabled":true,"critThreshold":90}"#.to_string());
    add("trailing comma", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":false,"critEnabled":false,}"#.to_string());
    add("empty text", String::new());
    add("open brace", "{".to_string());
    add("array", "[]".to_string());
    add("null", "null".to_string());
    add("string", "\"x\"".to_string());
    add("bom", format!("\u{feff}{}", edit(|_| {})));
    add("hex number", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":0x10,"critEnabled":false}"#.to_string());
    add("leading zero", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":05,"critEnabled":false}"#.to_string());
    add("exponent", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":7e1,"critEnabled":true,"critThreshold":9e1}"#.to_string());
    add("negative zero", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":-0,"critEnabled":true,"critThreshold":1}"#.to_string());
    add("huge", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":1e999,"critEnabled":false}"#.to_string());
    add("nan", r#"{"clusterId":"x","metricKey":"cpu.total","comparator":"Above","warnEnabled":true,"warnThreshold":NaN,"critEnabled":false}"#.to_string());
    cases
}

async fn run_create_corpus(w: &World, transcript: &mut Vec<String>) {
    let path = format!("/api/clusters/{}/alert-rules", w.cluster);
    for (label, text) in create_corpus() {
        let answer = raw(w, &w.token, "POST", &path, &text).await;
        transcript.push(format!("create {label} => {answer}"));
    }
}

/// The states a stored rule can be in: `(label, comparator, warn (on, threshold), crit (on, threshold), cooldown)`.
#[allow(clippy::type_complexity)]
const STORED: [(&str, &str, (bool, i32), (bool, i32), i32); 9] = [
    ("above both on 70/90", "Above", (true, 70), (true, 90), 300),
    ("below both on 30/10", "Below", (true, 30), (true, 10), 300),
    (
        "above warn off, crit on",
        "Above",
        (false, 0),
        (true, 90),
        300,
    ),
    (
        "above warn on, crit off",
        "Above",
        (true, 70),
        (false, 0),
        300,
    ),
    ("above both off", "Above", (false, 0), (false, 0), 300),
    (
        "legacy ABOVE, cooldown 0, misordered 90/70",
        "ABOVE",
        (true, 90),
        (true, 70),
        0,
    ),
    (
        "above warn off at 95, crit on 90",
        "Above",
        (false, 95),
        (true, 90),
        300,
    ),
    (
        "below warn on 5, crit off at 50",
        "Below",
        (true, 5),
        (false, 50),
        300,
    ),
    (
        "above both on, equal 80/80 (stored before the order check)",
        "Above",
        (true, 80),
        (true, 80),
        300,
    ),
];

/// The update bodies: `(label, raw body)`.
fn update_corpus() -> Vec<(String, String)> {
    let mut cases: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, raw: Value| cases.push((label.to_string(), raw.to_string()));
    add("empty", json!({}));
    add("metric key only", json!({"metricKey": "mem.used"}));
    add(
        "everything null",
        json!({"comparator": null, "warnEnabled": null, "warnThreshold": null, "critEnabled": null, "critThreshold": null, "cooldownSeconds": null}),
    );
    for comparator in [
        json!("Above"),
        json!("Below"),
        json!("above"),
        json!("below"),
        json!("ABOVE"),
        json!(""),
        json!(" Above"),
        json!("sideways"),
        json!(5),
        json!(["Above"]),
    ] {
        add(
            &format!("comparator {comparator}"),
            json!({"comparator": comparator}),
        );
    }
    for cooldown in [
        json!(0),
        json!(1),
        json!(86400),
        json!(86401),
        json!(-1),
        json!(600),
        json!(2147483648_i64),
        json!("60"),
        json!(60.5),
    ] {
        add(
            &format!("cooldown {cooldown}"),
            json!({"cooldownSeconds": cooldown}),
        );
    }
    for flag in [json!(true), json!(false), json!("true"), json!(1)] {
        add(&format!("warnEnabled {flag}"), json!({"warnEnabled": flag}));
        add(&format!("critEnabled {flag}"), json!({"critEnabled": flag}));
    }
    for threshold in [
        json!(0),
        json!(50),
        json!(70),
        json!(80),
        json!(95),
        json!(100),
        json!(-5),
        json!(2147483647),
        json!(-2147483648_i64),
        json!(2147483648_i64),
        json!(70.5),
        json!("70"),
    ] {
        add(
            &format!("warnThreshold {threshold}"),
            json!({"warnThreshold": threshold}),
        );
        add(
            &format!("critThreshold {threshold}"),
            json!({"critThreshold": threshold}),
        );
    }
    add(
        "warn on with threshold",
        json!({"warnEnabled": true, "warnThreshold": 60}),
    );
    add(
        "crit on with threshold",
        json!({"critEnabled": true, "critThreshold": 85}),
    );
    // a level switched on at the value it was left with (a stale threshold of a level that is off): the order check
    // reads the STORED FLAGS, so the pair is new and refused where the stored rule (the level off) is not that pair
    add(
        "warn on at 95",
        json!({"warnEnabled": true, "warnThreshold": 95}),
    );
    add(
        "crit on at 50",
        json!({"critEnabled": true, "critThreshold": 50}),
    );
    add(
        "both on, misordered Above",
        json!({"warnEnabled": true, "warnThreshold": 95, "critEnabled": true, "critThreshold": 90}),
    );
    add(
        "both on, ordered Above",
        json!({"warnEnabled": true, "warnThreshold": 60, "critEnabled": true, "critThreshold": 90}),
    );
    add(
        "both on, equal",
        json!({"warnEnabled": true, "warnThreshold": 90, "critEnabled": true, "critThreshold": 90}),
    );
    add(
        "both on, ordered Below",
        json!({"warnEnabled": true, "warnThreshold": 40, "critEnabled": true, "critThreshold": 10}),
    );
    add(
        "both on, misordered Below",
        json!({"warnEnabled": true, "warnThreshold": 10, "critEnabled": true, "critThreshold": 40}),
    );
    add(
        "swap to Below with the stored thresholds",
        json!({"comparator": "Below"}),
    );
    add(
        "swap to Above with the stored thresholds",
        json!({"comparator": "Above"}),
    );
    add(
        "form edit: every field sent back",
        json!({"metricKey": "cpu.total", "comparator": "Above", "warnEnabled": true, "warnThreshold": 70, "critEnabled": true, "critThreshold": 90, "cooldownSeconds": 300}),
    );
    add(
        "form edit of a Below rule",
        json!({"metricKey": "cpu.total", "comparator": "Below", "warnEnabled": true, "warnThreshold": 30, "critEnabled": true, "critThreshold": 10, "cooldownSeconds": 300}),
    );
    add(
        "form edit with the stored misordered thresholds",
        json!({"comparator": "ABOVE", "warnEnabled": true, "warnThreshold": 90, "critEnabled": true, "critThreshold": 70}),
    );
    add(
        "disable both",
        json!({"warnEnabled": false, "critEnabled": false}),
    );
    add(
        "disable warn, misordered thresholds sent",
        json!({"warnEnabled": false, "warnThreshold": 99, "critThreshold": 10}),
    );
    add(
        "bad comparator + cooldown 0 + crit on without threshold",
        json!({"comparator": "x", "cooldownSeconds": 0, "critEnabled": true}),
    );
    add(
        "cooldown 0 + warn on without threshold + misordered",
        json!({"cooldownSeconds": 0, "warnEnabled": true, "critThreshold": 1, "critEnabled": true}),
    );
    add(
        "bad filter + bad comparator",
        json!({"dimensionFilterJson": "not json", "comparator": "x"}),
    );
    add("bad filter alone", json!({"dimensionFilterJson": "[]"}));
    add(
        "good filter",
        json!({"dimensionFilterJson": "{\"mount\":\"/\"}"}),
    );
    add("unknown field", json!({"extra": 1}));
    add(
        "misspelt threshold",
        json!({"warnEnabled": true, "warnThreshhold": 70}),
    );
    add("snake case", json!({"warn_enabled": true}));
    add("group null", json!({"groupId": null}));
    add("channels null", json!({"channelsJson": null}));
    add("target null", json!({"targetUserId": null}));
    add("group not a uuid", json!({"groupId": "nope"}));
    cases
}

async fn run_update_corpus(w: &World, transcript: &mut Vec<String>) {
    let client = crate::connect_postgres(w.app.db.as_ref().unwrap().url(), "qa-d3b-http")
        .await
        .expect("connect the probe");
    for (index, (state, comparator, warn, crit, cooldown)) in STORED.into_iter().enumerate() {
        let id = w.create_ok(&body(|_| {})).await;
        // one platform admin per stored state: the write rate limit (240 a minute) is per user
        let admin = w
            .app
            .stub
            .mint(&TokenSpec::user(&format!("updater-{index}@validation.test")).admin());
        let path = format!("/api/clusters/{}/alert-rules/{id}", w.cluster);
        for (label, text) in update_corpus() {
            client
                .batch_execute(&format!(
                    "UPDATE alert_rules SET comparator = '{comparator}', warn_enabled = {}, warn_threshold = {}, \
                     crit_enabled = {}, crit_threshold = {}, cooldown_seconds = {cooldown}, \
                     dimension_filter_json = NULL, metric_key = 'cpu.total' WHERE id = '{id}'",
                    warn.0, warn.1, crit.0, crit.1
                ))
                .await
                .expect("reset the stored rule");
            let answer = raw(w, &admin, "PUT", &path, &text).await;
            let after = w.rule(&id).await;
            let mut after = after.as_object().cloned().unwrap_or_default();
            for key in ["id", "userId", "clusterId", "createdAt"] {
                after.remove(key);
            }
            transcript.push(format!(
                "update [{state}] {label} => {answer} | stored {}",
                Value::Object(after)
            ));
        }
    }
}

fn fingerprint(transcript: &[String]) -> u64 {
    let mut hash = FNV_START;
    for line in transcript {
        fnv(&mut hash, line);
    }
    hash
}

fn dump(name: &str, transcript: &[String]) {
    for line in transcript {
        println!("QA-D3B-{name} {line}");
    }
}

/// `(lines, accepted lines, fingerprint)` of the create transcript, measured on main `f4326ff5`.
const CREATE_TRANSCRIPT: (usize, usize, u64) = (105, 22, 2_683_139_464_551_646_225);

/// `(lines, accepted lines, fingerprint)` of the update transcript, measured on main `f4326ff5`.
const UPDATE_TRANSCRIPT: (usize, usize, u64) = (738, 405, 15_387_482_521_195_240_300);

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_qa_d3b_the_create_handler_answers_what_it_answered_before_the_move() {
    let w = database_world().await;
    let mut transcript = Vec::new();
    run_create_corpus(&w, &mut transcript).await;
    dump("CREATE", &transcript);
    let accepted = transcript.iter().filter(|l| l.contains("=> 201 ")).count();
    assert_eq!(
        (transcript.len(), accepted, fingerprint(&transcript)),
        CREATE_TRANSCRIPT,
        "the create transcript changed (lines, accepted, fingerprint); run with --nocapture and diff the QA-D3B-CREATE lines"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_qa_d3b_the_update_handler_answers_what_it_answered_before_the_move() {
    let w = database_world().await;
    let mut transcript = Vec::new();
    run_update_corpus(&w, &mut transcript).await;
    dump("UPDATE", &transcript);
    let accepted = transcript.iter().filter(|l| l.contains("=> 200 ")).count();
    assert_eq!(
        (transcript.len(), accepted, fingerprint(&transcript)),
        UPDATE_TRANSCRIPT,
        "the update transcript changed (lines, accepted, fingerprint); run with --nocapture and diff the QA-D3B-UPDATE lines"
    );
}
