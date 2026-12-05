//! VEZHA-112 QA: what the worst-breach fold (`is_worse_breach`) does at the edges of its input
//! (negative values, thresholds of very different magnitude, infinite and NaN averages, label
//! sets that tie on everything) and what it does to the incidents over SEVERAL evaluations (the
//! cooldown is per rule and label set, so the worst label set alternating opens one incident per
//! label set; a warning next to a critical one is not reported), plus the group incident and the
//! auto-resolve with a rule that has several label sets.
//!
//! A child module of the evaluator tests (shares `world()`, `rule_with`, `labels`, `ClusterWindows`).

use super::*;

/// A metric of a message: key, labels, value.
type Point<'a> = (&'a str, &'a [(&'a str, &'a str)], f64);

fn dim_of(mount: &str) -> String {
    compute_dim_hash(&labels(&[("mount", mount)]))
}

fn breach(rule: &EvaluatorRule, avg: f64, hash: &str) -> Option<RuleTrigger> {
    evaluate_threshold(rule, avg).map(|severity| RuleTrigger {
        rule: rule.clone(),
        severity,
        avg_value: avg,
        dim_hash: hash.to_string(),
    })
}

/// The breach the fold keeps after `points` (average, hash), in this order.
fn kept(rule: &EvaluatorRule, points: &[(f64, &str)]) -> Option<(Severity, u64, String)> {
    let mut triggers = HashMap::new();
    for (avg, hash) in points {
        if let Some(t) = breach(rule, *avg, hash) {
            keep_worst_breach(&mut triggers, t);
        }
    }
    triggers
        .remove(&rule.id)
        .map(|t| (t.severity, t.avg_value.to_bits(), t.dim_hash))
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}

/// The fold gives one answer for every order of `points`; returns it.
fn one_answer(rule: &EvaluatorRule, points: &[(f64, &str)]) -> (Severity, u64, String) {
    let mut seen = None;
    for order in permutations(points) {
        let got = kept(rule, &order).unwrap_or_else(|| panic!("no breach in {order:?}"));
        match &seen {
            None => seen = Some(got),
            Some(first) => assert_eq!(&got, first, "the order {order:?} changed the answer"),
        }
    }
    seen.unwrap()
}

#[test]
fn negative_thresholds_and_values_order_by_distance_for_above_and_below() {
    // Above with negative thresholds: warning from -20, critical from -5
    let above = rule_with("Above", Some(-20), Some(-5));
    // critical at -1 (4 past) beats critical at -4 (1 past)
    assert_eq!(
        one_answer(&above, &[(-1.0, "a"), (-4.0, "b")]),
        (Severity::Crit, (-1.0f64).to_bits(), "a".to_string())
    );
    // warning at -10 (10 past -20) beats warning at -19 (1 past)
    assert_eq!(
        one_answer(&above, &[(-19.0, "a"), (-10.0, "b")]),
        (Severity::Warn, (-10.0f64).to_bits(), "b".to_string())
    );
    // Below with negative thresholds: warning at or below -10, critical at or below -50
    let below = rule_with("Below", Some(-10), Some(-50));
    assert_eq!(
        one_answer(&below, &[(-60.0, "a"), (-55.0, "b")]),
        (Severity::Crit, (-60.0f64).to_bits(), "a".to_string())
    );
    assert_eq!(
        one_answer(&below, &[(-11.0, "a"), (-30.0, "b")]),
        (Severity::Warn, (-30.0f64).to_bits(), "b".to_string()),
        "the larger distance below the warning threshold, even though both are negative"
    );
    // a value on the other side of zero: Below warn 10, avg -5 is 15 past, avg 9 is 1 past
    let below = rule_with("Below", Some(10), None);
    assert_eq!(
        one_answer(&below, &[(9.0, "a"), (-5.0, "b")]),
        (Severity::Warn, (-5.0f64).to_bits(), "b".to_string())
    );
}

#[test]
fn distances_are_only_compared_inside_one_rule_and_severity_so_units_never_mix() {
    // a bytes rule: warning from 1 MB, critical from 2 GB. A warning that is 1.9 GB past its own
    // threshold has a distance 1.9e9 times that of a critical exactly at 2 GB (distance 0), and
    // still loses: the severity decides before any distance is looked at.
    let bytes = rule_with("Above", Some(1_000_000), Some(2_000_000_000));
    assert_eq!(
        one_answer(
            &bytes,
            &[(1_900_000_000.0, "warn"), (2_000_000_000.0, "crit")]
        ),
        (
            Severity::Crit,
            2_000_000_000.0f64.to_bits(),
            "crit".to_string()
        )
    );
    // a percent rule next to it keeps its own distances: the fold only ever sees ONE rule's
    // breaches (`triggers` is keyed by rule id), so a 60-percent distance is never weighed
    // against a 1e9-byte one.
    let a = rule_with("Above", Some(80), Some(95));
    let b = bytes.clone();
    let mut triggers = HashMap::new();
    keep_worst_breach(&mut triggers, breach(&a, 99.0, "x").unwrap());
    keep_worst_breach(&mut triggers, breach(&b, 2_100_000_000.0, "x").unwrap());
    keep_worst_breach(&mut triggers, breach(&a, 85.0, "y").unwrap());
    keep_worst_breach(&mut triggers, breach(&b, 1_500_000.0, "y").unwrap());
    assert_eq!(triggers.len(), 2);
    assert_eq!(triggers[&a.id].avg_value, 99.0, "the rule's own critical");
    assert_eq!(triggers[&b.id].avg_value, 2_100_000_000.0);
}

#[test]
fn a_nan_average_is_no_breach_and_never_reaches_the_fold() {
    for comparator in ["Above", "Below"] {
        let rule = rule_with(comparator, Some(80), Some(95));
        assert_eq!(evaluate_threshold(&rule, f64::NAN), None, "{comparator}");
        assert!(breach(&rule, f64::NAN, "a").is_none(), "{comparator}");
        // a NaN label set among real breaches changes nothing
        let (warn, crit) = if comparator == "Above" {
            (85.0, 99.0)
        } else {
            (15.0, 1.0)
        };
        let rule = if comparator == "Above" {
            rule
        } else {
            rule_with("Below", Some(20), Some(5))
        };
        let (_, bits, hash) = one_answer(&rule, &[(warn, "w"), (f64::NAN, "n"), (crit, "c")]);
        assert_eq!(
            (f64::from_bits(bits), hash.as_str()),
            (crit, "c"),
            "{comparator}"
        );
    }
}

#[test]
fn an_infinite_average_is_a_breach_of_infinite_distance_that_ties_only_with_itself() {
    let above = rule_with("Above", Some(80), Some(95));
    // +inf beats every finite critical, and two of them tie on the hash, in every order
    assert_eq!(
        one_answer(&above, &[(1e300, "big"), (f64::INFINITY, "inf")]),
        (Severity::Crit, f64::INFINITY.to_bits(), "inf".to_string())
    );
    assert_eq!(
        one_answer(
            &above,
            &[(f64::INFINITY, "z"), (f64::INFINITY, "b"), (99.0, "a")]
        ),
        (Severity::Crit, f64::INFINITY.to_bits(), "b".to_string())
    );
    // -inf is not an Above breach
    assert_eq!(evaluate_threshold(&above, f64::NEG_INFINITY), None);
    // Below: -inf is the worst, +inf is nothing
    let below = rule_with("Below", Some(20), Some(5));
    assert_eq!(
        one_answer(&below, &[(-1e300, "big"), (f64::NEG_INFINITY, "inf")]),
        (
            Severity::Crit,
            f64::NEG_INFINITY.to_bits(),
            "inf".to_string()
        )
    );
    assert_eq!(evaluate_threshold(&below, f64::INFINITY), None);
}

#[test]
fn the_order_is_total_and_antisymmetric_even_for_values_the_evaluator_never_hands_it() {
    // NaN averages cannot arrive (`evaluate_threshold` answers None for them), but the order must
    // not panic or answer "worse" both ways if one ever did: `total_cmp`, not `partial_cmp`.
    let rule = rule_with("Above", Some(80), Some(95));
    let neg_nan = f64::from_bits(f64::NAN.to_bits() | (1 << 63));
    let make = |avg: f64, hash: &str, severity: Severity| RuleTrigger {
        rule: rule.clone(),
        severity,
        avg_value: avg,
        dim_hash: hash.to_string(),
    };
    let items = vec![
        make(99.0, "a", Severity::Crit),
        make(f64::INFINITY, "b", Severity::Crit),
        make(f64::NAN, "c", Severity::Crit),
        make(neg_nan, "d", Severity::Crit),
        make(-1e300, "e", Severity::Crit),
        make(85.0, "f", Severity::Warn),
        make(f64::NAN, "g", Severity::Warn),
        make(85.0, "h", Severity::Warn),
    ];
    for x in &items {
        assert!(!is_worse_breach(x, x), "irreflexive: {}", x.dim_hash);
        for y in &items {
            if x.dim_hash != y.dim_hash {
                assert_ne!(
                    is_worse_breach(x, y),
                    is_worse_breach(y, x),
                    "exactly one of {} and {} is worse",
                    x.dim_hash,
                    y.dim_hash
                );
            }
        }
    }
    // the fold gives one answer in every order of the eight, never panics
    let mut winner: Option<String> = None;
    let heads: Vec<usize> = (0..items.len()).collect();
    for order in permutations(&heads).into_iter().step_by(37) {
        let mut triggers = HashMap::new();
        for i in order {
            let t = &items[i];
            keep_worst_breach(&mut triggers, make(t.avg_value, &t.dim_hash, t.severity));
        }
        let got = triggers[&rule.id].dim_hash.clone();
        match &winner {
            None => winner = Some(got),
            Some(first) => assert_eq!(&got, first),
        }
    }
    // transitivity over all triples
    for x in &items {
        for y in &items {
            for z in &items {
                if is_worse_breach(x, y) && is_worse_breach(y, z) {
                    assert!(
                        is_worse_breach(x, z),
                        "{} > {} > {}",
                        x.dim_hash,
                        y.dim_hash,
                        z.dim_hash
                    );
                }
            }
        }
    }
}

#[test]
fn a_label_set_without_labels_ties_by_its_default_hash_like_any_other_string() {
    // the empty label set hashes to "default" (`compute_dim_hash`); at an exact tie the smaller
    // string wins whether it is "default" or a hex hash, in either order
    let rule = rule_with("Above", Some(80), Some(95));
    let plain = compute_dim_hash(&HashMap::new());
    assert_eq!(plain, "default");
    let hashed = dim_of("/");
    let smaller = plain.clone().min(hashed.clone());
    assert_eq!(
        one_answer(&rule, &[(99.0, plain.as_str()), (99.0, hashed.as_str())]).2,
        smaller
    );
}

#[test]
fn two_label_sets_with_one_hash_keep_the_first_when_they_tie_on_everything() {
    // a collision of `compute_dim_hash` (VEZHA-115) or the same label set twice in a message:
    // equal severity, distance and hash is not "worse", so the held breach stays; a larger
    // distance still replaces it
    let rule = rule_with("Above", Some(80), Some(95));
    let mut triggers = HashMap::new();
    keep_worst_breach(&mut triggers, breach(&rule, 96.0, "same").unwrap());
    keep_worst_breach(&mut triggers, breach(&rule, 96.0, "same").unwrap());
    assert_eq!(triggers[&rule.id].avg_value, 96.0);
    keep_worst_breach(&mut triggers, breach(&rule, 98.0, "same").unwrap());
    assert_eq!(triggers[&rule.id].avg_value, 98.0);
    keep_worst_breach(&mut triggers, breach(&rule, 97.0, "same").unwrap());
    assert_eq!(triggers[&rule.id].avg_value, 98.0);
}

#[test]
fn the_evaluator_knows_two_severities_and_the_rank_orders_them() {
    // there is no info or unknown level: `Severity` has Warn and Crit and `rank` is total on them
    assert!(Severity::Crit.rank() > Severity::Warn.rank());
    let rule = rule_with("Above", Some(80), Some(95));
    for avg in [80.0, 94.9, 95.0, 1e9] {
        assert!(matches!(
            evaluate_threshold(&rule, avg),
            Some(Severity::Warn | Severity::Crit)
        ));
    }
    assert_eq!(evaluate_threshold(&rule, 79.9), None);
}

// ---------------------------------------------------------------------------
// Several evaluations (database tier)
// ---------------------------------------------------------------------------

/// The sample of message `n` (1-based) that makes the window's average after it `targets[n - 3]`:
/// the average of the first `k` samples is `targets[k - 3]`, so sample `k` is
/// `k * targets[k - 3] - (k - 1) * targets[k - 4]` (the window holds ten, so up to ten messages).
/// Messages 1..=3 are the warm-up and all carry `targets[0]`.
fn sample_for(targets: &[f64], n: usize) -> f64 {
    if n <= 3 {
        targets[0]
    } else {
        let k = n as f64;
        k * targets[n - 3] - (k - 1.0) * targets[n - 4]
    }
}

/// Sends messages of one rule's metric with the label sets of `tracks` (mount, the averages
/// wanted after message 3, 4, ...).
struct Driver<'a> {
    w: &'a World,
    windows: ClusterWindows,
    rules: Vec<EvaluatorRule>,
    tracks: Vec<(&'static str, Vec<f64>)>,
    sent: usize,
}

impl<'a> Driver<'a> {
    async fn start(
        w: &'a World,
        rules: Vec<EvaluatorRule>,
        tracks: Vec<(&'static str, Vec<f64>)>,
    ) -> Driver<'a> {
        let windows = ClusterWindows::new();
        Driver {
            w,
            windows,
            rules,
            tracks,
            sent: 0,
        }
    }

    /// Send messages until `upto` have been sent in all.
    async fn until(&mut self, upto: usize) {
        while self.sent < upto {
            self.sent += 1;
            let n = self.sent;
            let mounts: Vec<[(&str, &str); 1]> =
                self.tracks.iter().map(|(m, _)| [("mount", *m)]).collect();
            let message: Vec<Point<'_>> = self
                .tracks
                .iter()
                .zip(&mounts)
                .map(|((_, targets), pair)| ("disk.used_pct", &pair[..], sample_for(targets, n)))
                .collect();
            let telemetry = self.w.telemetry("server_id", n as u64, &message);
            evaluate(
                &self.w.biz_pool,
                &self.w.met_pool,
                &self.windows,
                &self.w.bus,
                &telemetry,
                &self.rules,
            )
            .await
            .unwrap();
        }
    }
}

/// `(severity, dim_hash)` of every incident, sorted.
async fn incident_kinds(w: &World) -> Vec<(String, String)> {
    let mut kinds: Vec<(String, String)> = w
        .biz
        .query("SELECT severity, metadata_json FROM incidents", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| {
            let metadata: serde_json::Value =
                serde_json::from_str(&r.get::<_, String>("metadata_json")).unwrap();
            (
                r.get::<_, String>("severity"),
                metadata["dim_hash"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    kinds.sort();
    kinds
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn when_the_worst_label_set_alternates_each_one_opens_one_incident_and_then_stays_silent() {
    // OWNER NOTE (TESTING.md): the cooldown is per rule AND label set, so a later different worst
    // label set opens its own incident while the first one's is still open. With two label sets
    // that swap places every message that is two incidents in all (one per label set per
    // cooldown), not one per message: the number of incidents is bounded by the number of label
    // sets, so the alternation does not flap.
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    // averages after message 3, 4, 5, 6, 7: `/` is the worst at 3, `/data` at 4, `/` at 5, ...
    let mut d = Driver::start(
        &w,
        vec![rule.clone()],
        vec![
            ("/", vec![99.0, 96.0, 99.0, 96.0, 99.0]),
            ("/data", vec![85.0, 99.0, 96.0, 99.0, 96.0]),
        ],
    )
    .await;
    d.until(3).await;
    assert_eq!(
        incident_kinds(&w).await,
        vec![("Critical".to_string(), dim_of("/"))],
        "message 3: `/` critical 99 beats `/data` warning 85"
    );
    d.until(4).await;
    let mut both = vec![
        ("Critical".to_string(), dim_of("/")),
        ("Critical".to_string(), dim_of("/data")),
    ];
    both.sort();
    assert_eq!(
        incident_kinds(&w).await,
        both,
        "message 4: `/data` is now the worst and opens its own incident beside the open one of `/`"
    );
    d.until(7).await;
    assert_eq!(
        incident_kinds(&w).await,
        both,
        "messages 5 to 7: the worst keeps alternating, both label sets are inside their cooldown"
    );
    assert_eq!(
        w.published("vezha.incident.started").await.len(),
        2,
        "one NATS message per incident"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_warning_label_set_next_to_a_critical_one_gets_no_incident_while_the_critical_is_worst() {
    // OWNER NOTE (TESTING.md): one incident per rule and message, so the breaching but lower
    // label set is not reported at all while a worse one of the rule keeps being the worst, even
    // after the worst one's incident is in its cooldown (before VEZHA-112 the later label set
    // won, so the warning would have been the one reported and the critical one hidden).
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let mut d = Driver::start(
        &w,
        vec![rule.clone()],
        vec![
            ("/", vec![99.0, 99.0, 99.0, 99.0]),
            ("/data", vec![85.0, 85.0, 85.0, 85.0]),
        ],
    )
    .await;
    d.until(6).await;
    assert_eq!(
        incident_kinds(&w).await,
        vec![("Critical".to_string(), dim_of("/"))]
    );
    assert_eq!(incidents_of(&w, &rule, &dim_of("/data")).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_worst_label_set_is_still_closed_by_the_auto_resolve_when_every_label_set_is_quiet() {
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), Some(95), 300, None)
        .await;
    let mut d = Driver::start(
        &w,
        vec![rule.clone()],
        vec![("/", vec![99.0, 50.0]), ("/data", vec![85.0, 50.0])],
    )
    .await;
    d.until(3).await;
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);
    // the incident is older than the rule's cooldown
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - make_interval(secs => 400), last_notified_at = NOW() - make_interval(secs => 400)",
            &[],
        )
        .await
        .unwrap();
    d.until(4).await;
    assert_eq!(
        w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
            .await,
        1,
        "nothing breaches any more: the incident of the worst label set is resolved"
    );
    assert_eq!(
        w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
            .await,
        1
    );
    assert_eq!(w.published("vezha.incident.resolved").await.len(), 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_names_only_the_group_whatever_the_order_of_the_rules_label_sets() {
    // Both orders of the metrics, a warning-only group and a critical one: the group incident has
    // the worst severity of its rules' worst breaches, its metadata holds only the group id (no
    // value, no dimension), its event is the title, and its notification names the severity;
    // no `vezha.incident.started` is published for a group (unchanged).
    let cases = [
        (vec![("/", 99.0), ("/data", 85.0)], "Critical"),
        (vec![("/data", 85.0), ("/", 99.0)], "Critical"),
        (vec![("/data", 85.0), ("/", 81.0)], "Warning"),
    ];
    for (points, expected) in cases {
        let w = world().await;
        w.channels().await;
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
        let mounts: Vec<[(&str, &str); 1]> = points.iter().map(|(m, _)| [("mount", *m)]).collect();
        for seq in 1..=3u64 {
            let mut message: Vec<Point<'_>> = points
                .iter()
                .zip(&mounts)
                .map(|((_, v), pair)| ("disk.used_pct", &pair[..], *v))
                .collect();
            message.push(("cpu.total", &[], 85.0));
            let telemetry = w.telemetry("server_id", seq, &message);
            evaluate(
                &w.biz_pool,
                &w.met_pool,
                &windows,
                &w.bus,
                &telemetry,
                &rules,
            )
            .await
            .unwrap();
        }
        let row = w
            .biz
            .query_one("SELECT severity, metadata_json, title FROM incidents", &[])
            .await
            .unwrap();
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "{points:?}"
        );
        assert_eq!(row.get::<_, String>("severity"), expected, "{points:?}");
        let metadata: serde_json::Value =
            serde_json::from_str(&row.get::<_, String>("metadata_json")).unwrap();
        // RE-RECORDED by VEZHA-111 (was `{ "group_id": .. }` alone): the group, the rules that
        // opened the incident (sorted) and their metrics (sorted)
        let mut rule_ids = [rules[0].id.to_string(), rules[1].id.to_string()];
        rule_ids.sort();
        assert_eq!(
            metadata,
            serde_json::json!({
                "group_id": group.to_string(),
                "rule_ids": rule_ids,
                "metric_keys": ["cpu.total", "disk.used_pct"],
            })
        );
        let event: String = w
            .biz
            .query_one("SELECT message FROM incident_events", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(event, row.get::<_, String>("title"));
        // RE-RECORDED by VEZHA-111 (was: nothing is published for a group incident): one
        // `incident.started`, at the level of the incident
        let started = w.published("vezha.incident.started").await;
        assert_eq!(started.len(), 1, "{points:?}");
        assert_eq!(started[0].json()["severity"], expected, "{points:?}");
        let notifications = w.published("vezha.notification.request").await;
        assert!(!notifications.is_empty());
        assert!(
            notifications.iter().all(|n| n.json()["body"]
                .as_str()
                .unwrap()
                .contains(&format!("({expected})"))),
            "{points:?}: {:?}",
            notifications.iter().map(|n| n.text()).collect::<Vec<_>>()
        );
    }
}
