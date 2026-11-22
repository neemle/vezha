//! VEZHA-115 (C): POST and PUT of an alert rule refuse a pair of thresholds in which the warning
//! level could never be reported: both levels on and `warnThreshold` not strictly below
//! `critThreshold` for an `Above` rule (not strictly above it for a `Below` rule), with the
//! stable new code `0x00050025`. The evaluator tests critical first and both comparisons include
//! the threshold, so EQUAL values make the warning level unreachable exactly as reversed ones do
//! (`the_warning_level_is_unreachable_when_it_is_not_strictly_inside_the_critical_one` in the
//! evaluator tests sweeps the averages).
//!
//! Every case runs against the in-memory store (every `cargo test`) and a database (`#[ignore]`d).
//! A child module of `alert_rule_validation_tests` (shares its `World` and request helpers).

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    BAD_COOLDOWN, MARKER, TestApp, TokenSpec, World, body, database_world, refusal, send_as,
};
use crate::alert_eval::Comparator;
use crate::{AlertThresholds, validate_alert_rule_threshold_order};

const ORDER: u64 = 0x0005_0025;
const ORDER_TEXT: &str = "warnThreshold must be below critThreshold for an Above rule and above \
                          critThreshold for a Below rule when both levels are enabled";

// ---------------------------------------------------------------------------------------------
// the check itself
// ---------------------------------------------------------------------------------------------

fn thresholds(comparator: &str, warn: Option<i32>, crit: Option<i32>) -> AlertThresholds {
    AlertThresholds {
        comparator: Comparator::parse(comparator),
        warn,
        crit,
    }
}

fn refused(after: AlertThresholds, stored: Option<AlertThresholds>) -> bool {
    match validate_alert_rule_threshold_order(after, stored) {
        Ok(()) => false,
        Err(error) => {
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.code, ORDER);
            assert_eq!(error.message, ORDER_TEXT);
            true
        }
    }
}

#[test]
fn the_order_check_follows_the_evaluators_comparators() {
    // (comparator, warn, crit, refused)
    let table: [(&str, Option<i32>, Option<i32>, bool); 30] = [
        ("Above", Some(70), Some(90), false),
        ("Above", Some(89), Some(90), false),
        ("Above", Some(90), Some(90), true),
        ("Above", Some(91), Some(90), true),
        ("Above", Some(90), Some(70), true),
        ("above", Some(90), Some(70), true),
        ("above", Some(70), Some(90), false),
        ("Above", Some(-10), Some(-5), false),
        ("Above", Some(-5), Some(-10), true),
        ("Above", Some(0), Some(0), true),
        ("Above", Some(i32::MIN), Some(i32::MAX), false),
        ("Above", Some(i32::MAX), Some(i32::MIN), true),
        ("Above", Some(i32::MAX), Some(i32::MAX), true),
        ("Below", Some(30), Some(10), false),
        ("Below", Some(11), Some(10), false),
        ("Below", Some(10), Some(10), true),
        ("Below", Some(9), Some(10), true),
        ("Below", Some(10), Some(30), true),
        ("below", Some(10), Some(30), true),
        ("below", Some(30), Some(10), false),
        ("Below", Some(-5), Some(-10), false),
        ("Below", Some(i32::MAX), Some(i32::MIN), false),
        ("Below", Some(i32::MIN), Some(i32::MAX), true),
        // a level that is off is not looked at, whatever its stored threshold
        ("Above", None, Some(90), false),
        ("Above", Some(95), None, false),
        ("Below", None, Some(10), false),
        ("Below", Some(5), None, false),
        ("Above", None, None, false),
        // a comparator the evaluator does not know never fires: no order to keep (0x00050020
        // refuses it earlier when it is in the request)
        (">", Some(90), Some(70), false),
        ("ABOVE", Some(90), Some(70), false),
    ];
    for (comparator, warn, crit, expected) in table {
        assert_eq!(
            refused(thresholds(comparator, warn, crit), None),
            expected,
            "{comparator} warn {warn:?} crit {crit:?}"
        );
    }
}

#[test]
fn an_update_that_leaves_the_stored_pair_as_it_is_is_not_refused_and_one_that_changes_it_is() {
    let stored = Some(thresholds("Above", Some(90), Some(70)));
    // the same rule re-sent unchanged (an edit form that sends every field): not refused
    assert!(!refused(thresholds("Above", Some(90), Some(70)), stored));
    // the other spelling of the same direction is the same rule
    assert!(!refused(thresholds("above", Some(90), Some(70)), stored));
    // any change of a threshold, the comparator or a switch that still leaves it misordered
    assert!(refused(thresholds("Above", Some(95), Some(70)), stored));
    assert!(refused(thresholds("Above", Some(90), Some(60)), stored));
    assert!(refused(thresholds("Above", Some(80), Some(80)), stored));
    // a change that fixes it, or that switches a level off, passes
    assert!(!refused(thresholds("Above", Some(60), Some(70)), stored));
    assert!(!refused(thresholds("Below", Some(90), Some(70)), stored));
    assert!(!refused(thresholds("Above", None, Some(70)), stored));
    // a stored rule that is in order does not excuse a misordered change
    let good = Some(thresholds("Above", Some(70), Some(90)));
    assert!(refused(thresholds("Above", Some(90), Some(70)), good));
}

// ---------------------------------------------------------------------------------------------
// the routes
// ---------------------------------------------------------------------------------------------

async fn create_refuses_a_warning_level_that_can_never_be_reported(w: &World) {
    let before = w.rules().await.len();
    let cases: Vec<(&str, Value)> = vec![
        (
            "Above, warn over crit",
            body(|b| {
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "Above, equal",
            body(|b| {
                b.insert("warnThreshold".into(), json!(80));
                b.insert("critThreshold".into(), json!(80));
            }),
        ),
        (
            "above (lower case), warn over crit",
            body(|b| {
                b.insert("comparator".into(), json!("above"));
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "Above, negative values",
            body(|b| {
                b.insert("warnThreshold".into(), json!(-5));
                b.insert("critThreshold".into(), json!(-10));
            }),
        ),
        (
            "Above, the extreme integers",
            body(|b| {
                b.insert("warnThreshold".into(), json!(i32::MAX));
                b.insert("critThreshold".into(), json!(i32::MIN));
            }),
        ),
        (
            "Below, warn under crit",
            body(|b| {
                b.insert("comparator".into(), json!("Below"));
                b.insert("warnThreshold".into(), json!(10));
                b.insert("critThreshold".into(), json!(30));
            }),
        ),
        (
            "Below, equal",
            body(|b| {
                b.insert("comparator".into(), json!("Below"));
                b.insert("warnThreshold".into(), json!(20));
                b.insert("critThreshold".into(), json!(20));
            }),
        ),
        (
            "below (lower case), warn under crit",
            body(|b| {
                b.insert("comparator".into(), json!("below"));
                b.insert("warnThreshold".into(), json!(10));
                b.insert("critThreshold".into(), json!(30));
            }),
        ),
        (
            "other fields do not matter (and are not echoed)",
            body(|b| {
                b.insert("metricKey".into(), json!(MARKER));
                b.insert("channelsJson".into(), json!(MARKER));
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
    ];
    for (label, case) in &cases {
        let response = w.create(case).await;
        refusal(&response, ORDER, "warnThreshold", label);
        assert_eq!(
            response.json()["error"],
            ORDER_TEXT,
            "{label}: the text is fixed"
        );
    }
    assert_eq!(w.rules().await.len(), before, "nothing was stored");
}

async fn create_accepts_every_pair_the_evaluator_can_report(w: &World) {
    let cases: Vec<(&str, Value)> = vec![
        (
            "Above, warn just under crit",
            body(|b| {
                b.insert("warnThreshold".into(), json!(89));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "Below, warn just over crit",
            body(|b| {
                b.insert("comparator".into(), json!("Below"));
                b.insert("warnThreshold".into(), json!(11));
                b.insert("critThreshold".into(), json!(10));
            }),
        ),
        (
            "the extreme integers in order",
            body(|b| {
                b.insert("warnThreshold".into(), json!(i32::MIN));
                b.insert("critThreshold".into(), json!(i32::MAX));
            }),
        ),
        (
            "only the warning level, a crit threshold that would be misordered is ignored",
            body(|b| {
                b.insert("critEnabled".into(), json!(false));
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "only the critical level",
            body(|b| {
                b.insert("warnEnabled".into(), json!(false));
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "equal thresholds with one level off",
            body(|b| {
                b.insert("critEnabled".into(), json!(false));
                b.insert("warnThreshold".into(), json!(90));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
        (
            "both levels off",
            body(|b| {
                b.insert("warnEnabled".into(), json!(false));
                b.insert("critEnabled".into(), json!(false));
                b.insert("warnThreshold".into(), json!(95));
                b.insert("critThreshold".into(), json!(90));
            }),
        ),
    ];
    for (label, case) in &cases {
        let created = w.create(case).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{label}: {}",
            created.text()
        );
    }
    assert_eq!(w.rules().await.len(), cases.len());
}

/// The order of the checks: the older body checks answer first, then this one, then the cluster
/// lookup (as every body check of POST: the token is the only gate before them).
async fn create_runs_the_order_check_after_the_older_body_checks_and_before_every_lookup(
    w: &World,
) {
    let misordered = |edit: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        body(|b| {
            b.insert("warnThreshold".into(), json!(95));
            b.insert("critThreshold".into(), json!(90));
            edit(b);
        })
    };
    let base = format!("/api/clusters/{}/alert-rules", w.cluster);
    let unknown_cluster = "/api/clusters/aaaaaaaa-1111-4000-8000-0000000000ff/alert-rules";
    let outsider = w
        .app
        .stub
        .mint(&TokenSpec::user("order-outsider@validation.test"));

    // the older checks win
    let comparator = w
        .create(&misordered(&|b| {
            b.insert("comparator".into(), json!(">"));
        }))
        .await;
    refusal(
        &comparator,
        0x0005_0020,
        "comparator",
        "bad comparator first",
    );
    let cooldown = w
        .create(&misordered(&|b| {
            b.insert("cooldownSeconds".into(), json!(0));
        }))
        .await;
    refusal(
        &cooldown,
        BAD_COOLDOWN,
        "cooldownSeconds",
        "bad cooldown first",
    );
    let filter = w
        .create(&misordered(&|b| {
            b.insert("dimensionFilterJson".into(), json!("not json"));
        }))
        .await;
    refusal(
        &filter,
        0x0005_001F,
        "dimensionFilterJson",
        "bad filter first",
    );
    // a bad group id is a lookup of the cluster's groups: the order check is before it
    let group = w
        .create(&misordered(&|b| {
            b.insert(
                "groupId".into(),
                json!("aaaaaaaa-1111-4000-8000-0000000000aa"),
            );
        }))
        .await;
    refusal(
        &group,
        ORDER,
        "warnThreshold",
        "before the references (0x00050023)",
    );

    // no token: 401, not the body
    let anonymous = send_as(w, None, "POST", &base, &misordered(&|_| {})).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    // a caller without access, an unknown cluster: told about the body, as for every body check
    let stranger = send_as(w, Some(&outsider), "POST", &base, &misordered(&|_| {})).await;
    refusal(&stranger, ORDER, "warnThreshold", "outsider");
    let nowhere = send_as(
        w,
        Some(&w.token),
        "POST",
        unknown_cluster,
        &misordered(&|_| {}),
    )
    .await;
    refusal(&nowhere, ORDER, "warnThreshold", "unknown cluster");
    // the same callers with a valid body keep their 403 and 404
    let stranger_valid = send_as(w, Some(&outsider), "POST", &base, &body(|_| {})).await;
    assert_eq!(stranger_valid.status, StatusCode::FORBIDDEN);
    let nowhere_valid = send_as(w, Some(&w.token), "POST", unknown_cluster, &body(|_| {})).await;
    assert_eq!(nowhere_valid.status, StatusCode::NOT_FOUND);
    assert!(w.rules().await.is_empty(), "nothing was stored");
}

async fn update_refuses_the_same_pairs_on_the_merged_rule_and_changes_nothing(w: &World) {
    // stored: Above, warn 70, crit 90
    let id = w.create_ok(&body(|_| {})).await;
    let stored = w.rule(&id).await;
    let cases: Vec<(&str, Value)> = vec![
        ("warn over the stored crit", json!({"warnThreshold": 95})),
        (
            "warn equal to the stored crit",
            json!({"warnThreshold": 90}),
        ),
        ("crit under the stored warn", json!({"critThreshold": 60})),
        (
            "crit equal to the stored warn",
            json!({"critThreshold": 70}),
        ),
        (
            "both, reversed",
            json!({"warnThreshold": 90, "critThreshold": 70}),
        ),
        (
            "both, equal",
            json!({"warnThreshold": 80, "critThreshold": 80}),
        ),
        (
            "the comparator turned to Below with the stored (Above-ordered) pair",
            json!({"comparator": "Below"}),
        ),
        ("lower case below, same", json!({"comparator": "below"})),
        (
            "an invalid change next to other fields: none is applied",
            json!({"warnThreshold": 95, "cooldownSeconds": 120, "metricKey": "mem.used"}),
        ),
    ];
    for (label, request) in &cases {
        let response = w.update(&id, request).await;
        refusal(&response, ORDER, "warnThreshold", label);
        assert_eq!(response.json()["error"], ORDER_TEXT, "{label}");
        assert_eq!(w.rule(&id).await, stored, "{label}: nothing was written");
    }

    // a level that is switched off needs no order; switching it on again checks the merged pair
    let off = w.update(&id, &json!({"critEnabled": false})).await;
    assert_eq!(off.status, StatusCode::OK, "{}", off.text());
    let warn_high = w.update(&id, &json!({"warnThreshold": 95})).await;
    assert_eq!(
        warn_high.status,
        StatusCode::OK,
        "warn alone: {}",
        warn_high.text()
    );
    let on_again = w
        .update(&id, &json!({"critEnabled": true, "critThreshold": 90}))
        .await;
    refusal(
        &on_again,
        ORDER,
        "warnThreshold",
        "crit back on under the stored warn 95",
    );
    let fixed = w
        .update(
            &id,
            &json!({"critEnabled": true, "critThreshold": 99, "warnThreshold": 95}),
        )
        .await;
    assert_eq!(fixed.status, StatusCode::OK, "{}", fixed.text());

    // the Below direction, merged with the stored values
    let below = w
        .update(
            &id,
            &json!({"comparator": "Below", "warnThreshold": 30, "critThreshold": 10}),
        )
        .await;
    assert_eq!(below.status, StatusCode::OK, "{}", below.text());
    let reversed = w.update(&id, &json!({"warnThreshold": 5})).await;
    refusal(
        &reversed,
        ORDER,
        "warnThreshold",
        "Below, warn under the stored crit",
    );
    let equal = w.update(&id, &json!({"critThreshold": 30})).await;
    refusal(
        &equal,
        ORDER,
        "warnThreshold",
        "Below, crit equal to the stored warn",
    );
    let ok = w.update(&id, &json!({"cooldownSeconds": 120})).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["warnThreshold"], 30);
    assert_eq!(ok.json()["critThreshold"], 10);
}

/// PUT: the 401 / 404 / 403 gates and the older body checks answer before this one.
async fn update_runs_the_order_check_after_the_gates_and_the_older_checks(w: &World) {
    let id = w.create_ok(&body(|_| {})).await;
    let stored = w.rule(&id).await;
    let path = format!("/api/clusters/{}/alert-rules/{id}", w.cluster);
    let unknown = format!(
        "/api/clusters/{}/alert-rules/aaaaaaaa-1111-4000-8000-0000000000ee",
        w.cluster
    );
    let misordered = json!({"warnThreshold": 95});
    let outsider = w
        .app
        .stub
        .mint(&TokenSpec::user("order-update-outsider@validation.test"));

    let anonymous = send_as(w, None, "PUT", &path, &misordered).await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.text()
    );
    let missing = send_as(w, Some(&w.token), "PUT", &unknown, &misordered).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());
    let foreign = send_as(w, Some(&outsider), "PUT", &path, &misordered).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{}", foreign.text());
    assert!(
        !foreign.text().contains("warnThreshold"),
        "a caller who may not touch the rule is told nothing about the body: {}",
        foreign.text()
    );
    let both = send_as(
        w,
        Some(&w.token),
        "PUT",
        &path,
        &json!({"warnThreshold": 95, "cooldownSeconds": 0}),
    )
    .await;
    refusal(
        &both,
        BAD_COOLDOWN,
        "cooldownSeconds",
        "the older check first",
    );
    let comparator = send_as(
        w,
        Some(&w.token),
        "PUT",
        &path,
        &json!({"warnThreshold": 95, "comparator": MARKER}),
    )
    .await;
    refusal(
        &comparator,
        0x0005_0020,
        "comparator",
        "the comparator first",
    );
    assert_eq!(w.rule(&id).await, stored, "nothing was written");
}

/// A rule stored misordered (before the check, or by hand) is untouched: it is listed as it is,
/// an update that leaves its pair alone (the edit form re-sends every field) goes through and
/// does not rewrite the pair, and a change that keeps it misordered is refused.
async fn a_rule_stored_misordered_is_untouched_and_stays_editable(w: &World) {
    let id = w.create_ok(&body(|_| {})).await;
    w.store_row(&id, "Above", 90, 70).await;
    let legacy = w.rule(&id).await;
    assert_eq!(legacy["warnThreshold"], 90);
    assert_eq!(legacy["critThreshold"], 70);

    let renamed = w
        .update(
            &id,
            &json!({"metricKey": "mem.used", "cooldownSeconds": 120}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    let resent = w
        .update(
            &id,
            &json!({"comparator": "Above", "warnEnabled": true, "warnThreshold": 90,
                    "critEnabled": true, "critThreshold": 70, "cooldownSeconds": 130}),
        )
        .await;
    assert_eq!(resent.status, StatusCode::OK, "{}", resent.text());
    let after = w.rule(&id).await;
    assert_eq!(
        after["warnThreshold"], 90,
        "the stored pair is not rewritten"
    );
    assert_eq!(after["critThreshold"], 70);
    assert_eq!(after["cooldownSeconds"], 130);

    let still = w.update(&id, &json!({"warnThreshold": 95})).await;
    refusal(
        &still,
        ORDER,
        "warnThreshold",
        "a change that keeps it misordered",
    );
    let fixed = w.update(&id, &json!({"warnThreshold": 60})).await;
    assert_eq!(fixed.status, StatusCode::OK, "{}", fixed.text());
}

impl World {
    /// Writes the stored row of the rule the way a rule stored before the check looks.
    async fn store_row(&self, id: &str, comparator: &str, warn: i32, crit: i32) {
        if let Some(db) = self.app.db.as_ref() {
            let client = crate::connect_postgres(db.url(), "threshold-order-probe")
                .await
                .expect("connect the probe");
            client
                .batch_execute(&format!(
                    "UPDATE alert_rules SET comparator = '{comparator}', \
                     warn_threshold = {warn}, crit_threshold = {crit} WHERE id = '{id}'"
                ))
                .await
                .expect("write the stored row");
        } else {
            let mut store = self.app.state.store.write().await;
            let rule = store
                .alert_rules
                .values_mut()
                .find(|rule| rule.id.to_string() == id)
                .expect("the rule is stored");
            rule.comparator = comparator.to_string();
            rule.warn_threshold = warn;
            rule.crit_threshold = crit;
        }
    }
}

// in memory: every `cargo test`

#[tokio::test]
async fn in_memory_create_refuses_a_warning_level_that_can_never_be_reported() {
    create_refuses_a_warning_level_that_can_never_be_reported(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_create_accepts_every_pair_the_evaluator_can_report() {
    create_accepts_every_pair_the_evaluator_can_report(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_create_runs_the_order_check_after_the_older_body_checks_and_before_every_lookup()
{
    create_runs_the_order_check_after_the_older_body_checks_and_before_every_lookup(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_update_refuses_the_same_pairs_on_the_merged_rule_and_changes_nothing() {
    update_refuses_the_same_pairs_on_the_merged_rule_and_changes_nothing(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_update_runs_the_order_check_after_the_gates_and_the_older_checks() {
    update_runs_the_order_check_after_the_gates_and_the_older_checks(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

#[tokio::test]
async fn in_memory_a_rule_stored_misordered_is_untouched_and_stays_editable() {
    a_rule_stored_misordered_is_untouched_and_stays_editable(
        &World::new(TestApp::in_memory().await).await,
    )
    .await;
}

// the database: `--ignored`

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_refuses_a_warning_level_that_can_never_be_reported() {
    create_refuses_a_warning_level_that_can_never_be_reported(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_accepts_every_pair_the_evaluator_can_report() {
    create_accepts_every_pair_the_evaluator_can_report(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_create_runs_the_order_check_after_the_older_body_checks_and_before_every_lookup()
{
    create_runs_the_order_check_after_the_older_body_checks_and_before_every_lookup(
        &database_world().await,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_update_refuses_the_same_pairs_on_the_merged_rule_and_changes_nothing() {
    update_refuses_the_same_pairs_on_the_merged_rule_and_changes_nothing(&database_world().await)
        .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_update_runs_the_order_check_after_the_gates_and_the_older_checks() {
    update_runs_the_order_check_after_the_gates_and_the_older_checks(&database_world().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_a_rule_stored_misordered_is_untouched_and_stays_editable() {
    a_rule_stored_misordered_is_untouched_and_stays_editable(&database_world().await).await;
}
