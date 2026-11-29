//! VEZHA-112: when several label sets of ONE rule breach in one evaluation, the incident's level,
//! value and dimension come from the WORST breach, never from the iteration order (VEZHA-47
//! pinned the old last-wins behaviour, re-recorded in `alert_eval/tests.rs`).
//!
//! The rule, in this order (`is_worse_breach`): the higher severity; the larger breach distance
//! (the average's distance past the threshold of the level it reached); the smaller dimension
//! hash. A child module of the evaluator tests (shares `world()`, `rule_with` and `labels`).

use super::*;

/// One label set of a message: its `mount` label and the average that reaches the rule.
type Point = (&'static str, f64);

fn dim_of(mount: &str) -> String {
    compute_dim_hash(&labels(&[("mount", mount)]))
}

/// What the evaluator's loop does with `points` evaluated in this order: the severity comes from
/// `evaluate_threshold` as in production, a breach is folded with `keep_worst_breach`.
fn folded(rule: &EvaluatorRule, points: &[Point]) -> Option<RuleTrigger> {
    let mut triggers = HashMap::new();
    for (mount, avg) in points {
        if let Some(severity) = evaluate_threshold(rule, *avg) {
            keep_worst_breach(
                &mut triggers,
                RuleTrigger {
                    rule: rule.clone(),
                    severity,
                    avg_value: *avg,
                    dim_hash: dim_of(mount),
                },
            );
        }
    }
    triggers.remove(&rule.id)
}

/// Every order of `items`.
fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in orders(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}

/// The folded breach is the same in every order of `points`: `(severity, value, mount)`.
fn same_in_every_order(rule: &EvaluatorRule, points: &[Point]) -> (Severity, f64, String) {
    let mut seen: Option<(Severity, f64, String)> = None;
    for order in orders(points) {
        let t = folded(rule, &order).unwrap_or_else(|| panic!("no breach for {order:?}"));
        let got = (t.severity, t.avg_value, t.dim_hash.clone());
        match &seen {
            None => seen = Some(got),
            Some(first) => assert_eq!(&got, first, "the order {order:?} changed the answer"),
        }
    }
    seen.unwrap()
}

#[test]
fn a_critical_breach_beats_a_warning_in_both_iteration_orders() {
    let rule = rule_with("Above", Some(80), Some(95));
    for order in [
        [("/", 99.0), ("/data", 85.0)],
        [("/data", 85.0), ("/", 99.0)],
    ] {
        let t = folded(&rule, &order).unwrap();
        assert_eq!(t.severity, Severity::Crit, "{order:?}");
        assert_eq!(t.avg_value, 99.0, "{order:?}");
        assert_eq!(t.dim_hash, dim_of("/"), "{order:?}");
    }
}

#[test]
fn a_critical_breach_with_the_smallest_distance_still_beats_the_widest_warning() {
    // severity decides first: critical at exactly its threshold (distance 0) over a warning
    // 14.9 past its own
    let above = rule_with("Above", Some(80), Some(95));
    let got = same_in_every_order(&above, &[("/", 94.9), ("/data", 95.0)]);
    assert_eq!(got, (Severity::Crit, 95.0, dim_of("/data")));
    let below = rule_with("Below", Some(20), Some(5));
    let got = same_in_every_order(&below, &[("/", 5.0), ("/data", 6.0)]);
    assert_eq!(got, (Severity::Crit, 5.0, dim_of("/")));
}

#[test]
fn three_label_sets_give_the_worst_one_in_all_six_orders() {
    let rule = rule_with("Above", Some(80), Some(95));
    // a warning, a critical 1 past, a critical 4 past: the last one is the worst
    let got = same_in_every_order(&rule, &[("/", 85.0), ("/var", 96.0), ("/data", 99.0)]);
    assert_eq!(got, (Severity::Crit, 99.0, dim_of("/data")));
    // no critical: the widest warning
    let got = same_in_every_order(&rule, &[("/", 81.0), ("/var", 90.0), ("/data", 85.0)]);
    assert_eq!(got, (Severity::Warn, 90.0, dim_of("/var")));
    // a quiet label set among them changes nothing
    let got = same_in_every_order(&rule, &[("/", 85.0), ("/var", 10.0), ("/data", 99.0)]);
    assert_eq!(got, (Severity::Crit, 99.0, dim_of("/data")));
}

#[test]
fn at_equal_severity_the_larger_breach_distance_wins_in_both_orders() {
    let above = rule_with("Above", Some(80), Some(95));
    let got = same_in_every_order(&above, &[("/", 96.0), ("/data", 99.0)]);
    assert_eq!(got, (Severity::Crit, 99.0, dim_of("/data")));
    let got = same_in_every_order(&above, &[("/", 90.0), ("/data", 82.0)]);
    assert_eq!(got, (Severity::Warn, 90.0, dim_of("/")));
    // Below: the distance runs downwards
    let below = rule_with("Below", Some(20), Some(5));
    let got = same_in_every_order(&below, &[("/", 4.0), ("/data", 0.0)]);
    assert_eq!(got, (Severity::Crit, 0.0, dim_of("/data")));
    let got = same_in_every_order(&below, &[("/", 19.0), ("/data", 10.0)]);
    assert_eq!(got, (Severity::Warn, 10.0, dim_of("/data")));
}

#[test]
fn an_exact_tie_goes_to_the_smaller_dimension_hash_in_every_order() {
    let rule = rule_with("Above", Some(80), Some(95));
    let (a, b, c) = (dim_of("/"), dim_of("/data"), dim_of("/var"));
    let smallest = [&a, &b, &c].into_iter().min().unwrap().clone();
    let got = same_in_every_order(&rule, &[("/", 99.0), ("/data", 99.0), ("/var", 99.0)]);
    assert_eq!(got, (Severity::Crit, 99.0, smallest));
    // a warning tie, two label sets
    let got = same_in_every_order(&rule, &[("/", 85.0), ("/data", 85.0)]);
    assert_eq!(got.2, a.min(b));
    assert_eq!((got.0, got.1), (Severity::Warn, 85.0));
}

#[test]
fn a_single_breach_is_kept_as_it_is_and_a_quiet_label_set_never_replaces_it() {
    let rule = rule_with("Above", Some(80), Some(95));
    for order in [
        [("/", 85.0), ("/data", 50.0)],
        [("/data", 50.0), ("/", 85.0)],
    ] {
        let t = folded(&rule, &order).unwrap();
        assert_eq!(
            (t.severity, t.avg_value, t.dim_hash),
            (Severity::Warn, 85.0, dim_of("/")),
            "{order:?}"
        );
    }
    assert!(folded(&rule, &[("/", 50.0), ("/data", 60.0)]).is_none());
    let t = folded(&rule, &[("/", 99.0)]).unwrap();
    assert_eq!((t.severity, t.avg_value), (Severity::Crit, 99.0));
}

#[test]
fn the_fold_is_per_rule_and_a_breach_is_replaced_only_by_a_strictly_worse_one() {
    let (a, b) = (
        rule_with("Above", Some(80), Some(95)),
        rule_with("Above", Some(80), Some(95)),
    );
    let mut triggers = HashMap::new();
    let mk = |rule: &EvaluatorRule, severity, avg, mount: &str| RuleTrigger {
        rule: rule.clone(),
        severity,
        avg_value: avg,
        dim_hash: dim_of(mount),
    };
    keep_worst_breach(&mut triggers, mk(&a, Severity::Crit, 99.0, "/"));
    keep_worst_breach(&mut triggers, mk(&b, Severity::Warn, 85.0, "/"));
    // the other rule's warning did not touch the first rule's critical
    assert_eq!(triggers[&a.id].severity, Severity::Crit);
    assert_eq!(triggers[&b.id].severity, Severity::Warn);
    // the same breach again is not "worse": the held one stays
    assert!(!is_worse_breach(
        &mk(&a, Severity::Crit, 99.0, "/"),
        &mk(&a, Severity::Crit, 99.0, "/")
    ));
    assert_eq!(triggers.len(), 2);
}

// ---------------------------------------------------------------------------
// Through `evaluate`: the incident, its metadata, its event and the NATS message
// ---------------------------------------------------------------------------

type Message<'a> = [(&'a str, &'a [(&'a str, &'a str)], f64)];

/// Run three messages (the window needs three samples before it reports) with `points` of the
/// rule's metric, in this order of label sets, and return the rule.
async fn evaluate_disk(w: &World, points: &[Point]) -> EvaluatorRule {
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let windows = ClusterWindows::new();
    let mounts: Vec<[(&str, &str); 1]> = points.iter().map(|(m, _)| [("mount", *m)]).collect();
    for seq in 1..=3u64 {
        let message: Vec<_> = points
            .iter()
            .zip(&mounts)
            .map(|((_, avg), pair)| ("disk.used_pct", &pair[..], *avg))
            .collect();
        let message: &Message = &message;
        let telemetry = w.telemetry("server_id", seq, message);
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.client,
            &telemetry,
            std::slice::from_ref(&rule),
        )
        .await
        .unwrap();
    }
    rule
}

/// The one incident of the evaluation says `severity` at `value`, past `threshold`, for the label
/// set `mount`: in the row, its metadata, its event and the NATS message.
async fn assert_reported(
    w: &World,
    rule: &EvaluatorRule,
    severity: &str,
    value: f64,
    threshold: i32,
    mount: &str,
) {
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    let row = w
        .biz
        .query_one(
            "SELECT id, title, severity, metadata_json FROM incidents",
            &[],
        )
        .await
        .unwrap();
    let incident_id: Uuid = row.get("id");
    assert_eq!(row.get::<_, String>("severity"), severity);
    assert_eq!(
        row.get::<_, String>("title"),
        format!("disk.used_pct {severity} threshold breached")
    );
    let metadata: serde_json::Value =
        serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
    assert_eq!(
        metadata,
        serde_json::json!({
            "rule_id": rule.id.to_string(), "metric_key": "disk.used_pct",
            "avg_value": value, "threshold": threshold, "dim_hash": dim_of(mount)
        })
    );
    let event: String = w
        .biz
        .query_one("SELECT message FROM incident_events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        event,
        format!(
            "Metric disk.used_pct {severity} threshold breached: avg={value:.2}, threshold={threshold}"
        )
    );
    let started = w.published("vezha.incident.started").await;
    assert_eq!(started.len(), 1);
    let started = started[0].json();
    assert_eq!(started["incident_id"], serde_json::json!(incident_id));
    assert_eq!(started["severity"], severity);
    assert_eq!(started["avg_value"], value);
    assert_eq!(started["threshold"], threshold);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_the_critical_label_set_is_reported_whether_it_comes_first_or_last() {
    for points in [
        [("/", 99.0), ("/data", 85.0)],
        [("/data", 85.0), ("/", 99.0)],
    ] {
        let w = world().await;
        let rule = evaluate_disk(&w, &points).await;
        assert_reported(&w, &rule, "Critical", 99.0, 95, "/").await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_three_label_sets_report_the_worst_in_any_order() {
    // warning 85, critical 96 (1 past), critical 99 (4 past): `/var` is the worst, first, middle
    // or last
    let all = [("/", 85.0), ("/data", 96.0), ("/var", 99.0)];
    for points in orders(&all) {
        let w = world().await;
        let rule = evaluate_disk(&w, &points).await;
        assert_reported(&w, &rule, "Critical", 99.0, 95, "/var").await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_an_equal_tie_reports_the_same_label_set_in_both_orders() {
    let smaller = if dim_of("/") < dim_of("/data") {
        "/"
    } else {
        "/data"
    };
    for points in [
        [("/", 99.0), ("/data", 99.0)],
        [("/data", 99.0), ("/", 99.0)],
    ] {
        let w = world().await;
        let rule = evaluate_disk(&w, &points).await;
        assert_reported(&w, &rule, "Critical", 99.0, 95, smaller).await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn through_evaluate_a_single_breach_is_reported_unchanged_next_to_a_quiet_label_set() {
    for points in [
        [("/", 50.0), ("/data", 85.0)],
        [("/data", 85.0), ("/", 50.0)],
    ] {
        let w = world().await;
        let rule = evaluate_disk(&w, &points).await;
        assert_reported(&w, &rule, "Warning", 85.0, 80, "/data").await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_reports_the_worst_breach_of_a_rule_with_several_label_sets() {
    // the group incident takes the worst severity of its rules' triggers; a rule's trigger is now
    // its worst breach, so a critical label set of one rule is no longer hidden by a later warning
    let w = world().await;
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'disk and cpu', 300)",
            &[&group, &w.id("owner_user_id"), &w.id("cluster_id")],
        )
        .await
        .unwrap();
    let disk = w
        .rule(
            "disk.used_pct",
            "Above",
            Some(80),
            Some(95),
            300,
            Some(group),
        )
        .await;
    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, Some(group))
        .await;
    let windows = ClusterWindows::new();
    let rules = [disk, cpu];
    for seq in 1..=3u64 {
        let telemetry = w.telemetry(
            "server_id",
            seq,
            &[
                ("disk.used_pct", &[("mount", "/")], 99.0),
                ("disk.used_pct", &[("mount", "/data")], 85.0),
                ("cpu.total", &[], 85.0),
            ],
        );
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.client,
            &telemetry,
            &rules,
        )
        .await
        .unwrap();
    }
    let severity: String = w
        .biz
        .query_one("SELECT severity FROM incidents", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    assert_eq!(severity, "Critical");
}
