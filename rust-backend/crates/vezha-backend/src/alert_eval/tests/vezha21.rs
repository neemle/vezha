//! VEZHA-21: the in-memory window under the evaluator.
//!
//! The decisions of the evaluator (what fires, what resolves) are made from two things per
//! message: the `triggers` (the worst breach of each rule) and the `Verdicts` (every rule and
//! dimension that was found breaching or clear). Both are built by `judge_message` from the
//! windowed average of each metric THAT A RULE NAMES. The first test replays generated messages
//! through the Redis window (`alert_window::legacy`, on the Redis stub) and through the memory
//! window, feeds each answer to the SAME `judge_message`, and compares what it decides. The
//! cooldown and the auto-resolve window are read from the database by code this change does not
//! touch, from those two values.
//!
//! Only the referenced metrics are compared against the Redis oracle: the evaluator gives a
//! window to no other metric (a flood of unreferenced metrics must not be able to fill the memory
//! cap), and the tests below pin that, the cold start of a metric that becomes referenced, and
//! the flood scenarios.
//!
//! A child module of the evaluator tests (shares `rule_with`, `labels`, `world()`).

use super::*;
use crate::alert_window::harness::{Both, Rng, stream};
use std::collections::VecDeque;
use std::sync::Arc;

fn rules() -> Vec<EvaluatorRule> {
    let cluster = Uuid::from_u128(0xC1);
    let mut rules = Vec::new();
    for (metric, comparator, warn, crit, filter, group) in [
        ("cpu.total", "Above", Some(50), Some(90), None, None),
        (
            "cpu.total",
            "Above",
            Some(70),
            None,
            None,
            Some(Uuid::from_u128(0x61)),
        ),
        ("mem.free", "Below", Some(10), Some(5), None, None),
        (
            "disk.used_pct",
            "Above",
            Some(70),
            None,
            Some(r#"{"mount":"/data"}"#),
            None,
        ),
        (
            "disk.used_pct",
            "Above",
            Some(80),
            Some(95),
            None,
            Some(Uuid::from_u128(0x61)),
        ),
        ("load.1m", "above", None, None, None, None),
    ] {
        let mut rule = rule_with(comparator, warn, crit);
        rule.metric_key = metric.to_string();
        rule.cluster_id = cluster;
        rule.dimension_filter_json = filter.map(str::to_string);
        rule.group_id = group;
        rules.push(rule);
    }
    rules
}

/// A value on the grid the rules' thresholds sit on (so that "at the threshold" is common).
fn level(rng: &mut Rng) -> f64 {
    const AT: [f64; 12] = [
        0.0, 4.0, 5.0, 10.0, 11.0, 50.0, 69.0, 70.0, 80.0, 90.0, 95.0, 100.0,
    ];
    if rng.chance(50) {
        AT[rng.below(AT.len() as u64) as usize]
    } else {
        rng.below(400) as f64 / 4.0
    }
}

type Decided = (
    Vec<(Uuid, String, u64, String)>,
    Vec<(Uuid, Vec<String>, Vec<String>)>,
);

/// What `judge_message` decided, as a comparable value.
fn decided(triggers: &HashMap<Uuid, RuleTrigger>, verdicts: &Verdicts) -> Decided {
    let mut t: Vec<_> = triggers
        .values()
        .map(|t| {
            (
                t.rule.id,
                format!("{:?}", t.severity),
                if t.avg_value.is_nan() {
                    u64::MAX
                } else {
                    t.avg_value.to_bits()
                },
                t.dim_hash.clone(),
            )
        })
        .collect();
    t.sort();
    let mut v: Vec<_> = verdicts
        .rules()
        .iter()
        .map(|(id, verdict)| {
            let mut breaching: Vec<String> = verdict.breaching().iter().cloned().collect();
            let mut clear: Vec<String> = verdict.clear().iter().cloned().collect();
            breaching.sort();
            clear.sort();
            (*id, breaching, clear)
        })
        .collect();
    v.sort();
    (t, v)
}

/// Whether some rule of `rules` names the metric (the evaluator gives a window only to those).
fn referenced(rules: &[EvaluatorRule], metric: &MetricPoint) -> bool {
    rules.iter().any(|r| r.metric_key == metric.metric_key)
}

#[tokio::test]
async fn the_fire_and_resolve_inputs_of_every_message_are_the_same_from_either_window() {
    let rules = rules();
    let cluster = Uuid::from_u128(0xC1);
    let server = Uuid::from_u128(0x5E);
    let mut messages = 0;
    let mut breaches = 0;
    let mut clears = 0;
    let mut warmups = 0;
    for seed in 1..=40u64 {
        let mut both = Both::new().await;
        both.cluster = cluster;
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for step in stream(&mut rng, 120, false) {
            both.advance(step.dt_ms);
            let telemetry = TelemetryAccepted {
                server_id: server,
                cluster_id: Some(cluster),
                session_id: step.session.clone(),
                seq: step.seq,
                // two metrics no rule names ("net.rx", "proc.count") are interleaved with the
                // referenced ones: the memory window must not hold them, and the Redis window
                // (the oracle) is only asked about the referenced ones
                metrics: [
                    ("cpu.total", labels(&[])),
                    ("net.rx", labels(&[("if", "eth0")])),
                    ("mem.free", labels(&[])),
                    ("disk.used_pct", labels(&[("mount", "/")])),
                    ("proc.count", labels(&[])),
                    ("disk.used_pct", labels(&[("mount", "/data")])),
                    ("load.1m", labels(&[])),
                ]
                .into_iter()
                .map(|(key, labels)| MetricPoint {
                    metric_key: key.to_string(),
                    labels,
                    value: level(&mut rng),
                })
                .collect(),
            };
            // the Redis window answers every REFERENCED metric of the message first (it needs
            // `await`); a series is told apart by its ordinal among the referenced metrics
            let mut old: VecDeque<Option<f64>> = VecDeque::new();
            let mut ordinal = 0;
            for metric in &telemetry.metrics {
                if !referenced(&rules, metric) {
                    continue;
                }
                old.push_back(
                    both.legacy_push(
                        ordinal,
                        metric.value,
                        DEFAULT_WINDOW_SAMPLES,
                        &step.session,
                        step.seq,
                    )
                    .await,
                );
                ordinal += 1;
            }
            let referenced_count = ordinal;
            let (old_triggers, old_verdicts) = judge_message(&rules, &telemetry, |_, _| {
                old.pop_front().expect("one answer per referenced metric")
            });
            assert!(
                old.is_empty(),
                "judge_message asked for every referenced metric"
            );
            let mut index = 0;
            let (new_triggers, new_verdicts) = judge_message(&rules, &telemetry, |metric, _| {
                assert!(
                    referenced(&rules, metric),
                    "a metric no rule names was given a window: {}",
                    metric.metric_key
                );
                let answer = both.fresh_push(
                    index,
                    metric.value,
                    DEFAULT_WINDOW_SAMPLES,
                    &step.session,
                    step.seq,
                );
                index += 1;
                answer
            });
            assert_eq!(index, referenced_count);
            assert_eq!(referenced_count, 5);
            assert_eq!(
                both.windows.stats().series,
                5,
                "only the five referenced series are held"
            );
            let (old_d, new_d) = (
                decided(&old_triggers, &old_verdicts),
                decided(&new_triggers, &new_verdicts),
            );
            assert_eq!(
                old_d, new_d,
                "seed {seed}, message ({}, {}): the two windows led to different decisions",
                step.session, step.seq
            );
            messages += 1;
            breaches += old_d.0.len();
            clears += old_d.1.iter().map(|(_, _, c)| c.len()).sum::<usize>();
            warmups += usize::from(old_d.1.is_empty());
        }
    }
    assert_eq!(messages, 4_800);
    // the replay reached every kind of decision, so equality is not vacuous
    assert!(breaches > 1_000, "{breaches} breaches");
    assert!(clears > 1_000, "{clears} clear verdicts");
    assert!(warmups > 50, "{warmups} messages that evaluated nothing");
}

/// A telemetry message of `server` with the given `(metric, label set)` points, all valued 1.0.
fn message(
    server: u128,
    seq: u64,
    points: Vec<(String, HashMap<String, String>)>,
) -> TelemetryAccepted {
    TelemetryAccepted {
        server_id: Uuid::from_u128(server),
        cluster_id: Some(Uuid::from_u128(0xC1)),
        session_id: "s".to_string(),
        seq,
        metrics: points
            .into_iter()
            .map(|(metric_key, labels)| MetricPoint {
                metric_key,
                labels,
                value: 1.0,
            })
            .collect(),
    }
}

/// What `evaluate` does with the windows of one message, without a database: the windows that
/// `judge_message` asks for. Returns the metric keys it asked for, and each one's answer.
fn judge_into(
    windows: &ClusterWindows,
    rules: &[EvaluatorRule],
    telemetry: &TelemetryAccepted,
) -> Vec<(String, Option<f64>)> {
    let cluster_id = telemetry.cluster_id.unwrap();
    let mut asked = Vec::new();
    judge_message(rules, telemetry, |metric, dim_hash| {
        let answer = windows.push(
            cluster_id,
            &SeriesRef {
                server_id: telemetry.server_id,
                metric_key: &metric.metric_key,
                dim_hash,
            },
            &Sample {
                value: metric.value,
                session_id: &telemetry.session_id,
                seq: telemetry.seq,
            },
            DEFAULT_WINDOW_SAMPLES,
        );
        asked.push((metric.metric_key.clone(), answer));
        answer
    });
    asked
}

fn rules_for(metrics: &[&str]) -> Vec<EvaluatorRule> {
    metrics
        .iter()
        .map(|m| {
            let mut r = rule_with("Above", Some(1000), None);
            r.metric_key = (*m).to_string();
            r
        })
        .collect()
}

fn keys(asked: &[(String, Option<f64>)]) -> Vec<&str> {
    asked.iter().map(|(k, _)| k.as_str()).collect()
}

#[test]
fn a_metric_no_rule_names_is_never_given_a_window() {
    let windows = ClusterWindows::new();
    let rules = rules_for(&["cpu.total"]);
    let tel = message(
        1,
        1,
        vec![
            ("cpu.total".into(), labels(&[])),
            ("net.rx".into(), labels(&[("if", "eth0")])),
            ("mem.free".into(), labels(&[])),
        ],
    );
    assert_eq!(keys(&judge_into(&windows, &rules, &tel)), ["cpu.total"]);
    assert_eq!(windows.stats().series, 1, "one series, not three");
    // a cluster with no rules at all holds no window
    let windows = ClusterWindows::new();
    assert!(judge_into(&windows, &[], &tel).is_empty());
    assert_eq!(windows.stats().series, 0);
}

#[test]
fn a_metric_that_becomes_referenced_starts_cold_and_reports_at_its_third_sample() {
    // a rule on `mem.free` is created while `cpu.total` already has a warm window: the new
    // rule's metric needs three samples of its own (`alert_window`, "Which series get a window")
    let windows = ClusterWindows::new();
    let before = rules_for(&["cpu.total"]);
    let after = rules_for(&["cpu.total", "mem.free"]);
    let reported = |asked: &[(String, Option<f64>)], metric: &str| -> bool {
        asked
            .iter()
            .find(|(k, _)| k == metric)
            .unwrap_or_else(|| panic!("{metric} was not asked for"))
            .1
            .is_some()
    };
    for seq in 1..=5 {
        let asked = answer_of_for(&windows, &before, seq);
        assert_eq!(keys(&asked), ["cpu.total"], "mem.free has no window yet");
        assert_eq!(reported(&asked, "cpu.total"), seq >= 3);
    }
    assert_eq!(windows.stats().series, 1);
    // the rules reload: mem.free is referenced from sequence 6 on
    let mut mem = Vec::new();
    for seq in 6..=8 {
        let asked = answer_of_for(&windows, &after, seq);
        assert!(
            reported(&asked, "cpu.total"),
            "the warm window of cpu.total is not reset (seq {seq})"
        );
        mem.push(reported(&asked, "mem.free"));
    }
    assert_eq!(mem, [false, false, true], "cold until its third sample");
    assert_eq!(windows.stats().series, 2);
}

fn answer_of_for(
    windows: &ClusterWindows,
    rules: &[EvaluatorRule],
    seq: u64,
) -> Vec<(String, Option<f64>)> {
    judge_into(
        windows,
        rules,
        &message(
            1,
            seq,
            vec![
                ("cpu.total".to_string(), labels(&[])),
                ("mem.free".to_string(), labels(&[])),
            ],
        ),
    )
}

#[test]
fn a_flood_of_unreferenced_metrics_and_label_sets_costs_no_window_at_all() {
    let windows = ClusterWindows::with_clock_and_cap(Arc::new(|| 0), 50);
    let rules = rules_for(&["cpu.total"]);
    // server B: its established series (the referenced metric, two samples)
    for seq in 1..=2 {
        judge_into(
            &windows,
            &rules,
            &message(0xB, seq, vec![("cpu.total".into(), labels(&[]))]),
        );
    }
    // server A: 20 000 invented metric keys and 20 000 invented label sets of an unreferenced
    // metric, in messages of 500 points
    for chunk in 0..80u64 {
        let points = (0..500u64)
            .map(|i| {
                let n = chunk * 500 + i;
                if chunk % 2 == 0 {
                    (format!("invented.{n}"), labels(&[]))
                } else {
                    ("net.rx".to_string(), labels(&[("if", &format!("veth{n}"))]))
                }
            })
            .collect();
        judge_into(&windows, &rules, &message(0xA, chunk + 1, points));
    }
    assert_eq!(windows.stats().series, 1, "only B's series exists");
    assert_eq!(
        windows.stats().refused,
        0,
        "the flood never even reached the cap"
    );
    // B warms up normally
    let asked = judge_into(
        &windows,
        &rules,
        &message(0xB, 3, vec![("cpu.total".into(), labels(&[]))]),
    );
    assert_eq!(asked, [("cpu.total".to_string(), Some(1.0))]);
    assert_eq!(windows.stats().samples, 3);
}

#[test]
fn a_flood_of_label_sets_of_a_referenced_metric_stops_at_the_servers_quota_and_never_touches_server_b()
 {
    // cap 50: the quota of ONE server is a quarter of it (12), so A's flood stops at 12 series and
    // never reaches the cap (it did, with 45 series, before the per-server quota was added)
    let windows = ClusterWindows::with_clock_and_cap(Arc::new(|| 0), 50);
    let rules = rules_for(&["disk.used_pct"]);
    let cluster = Uuid::from_u128(0xC1);
    // B: 5 mounts, two samples each
    let mounts = ["/", "/data", "/var", "/home", "/tmp"];
    let b_points = || -> Vec<(String, HashMap<String, String>)> {
        mounts
            .iter()
            .map(|m| ("disk.used_pct".to_string(), labels(&[("mount", m)])))
            .collect()
    };
    for seq in 1..=2 {
        judge_into(&windows, &rules, &message(0xB, seq, b_points()));
    }
    // A invents 20 000 mounts of the SAME referenced metric
    for chunk in 0..40u64 {
        let points = (0..500u64)
            .map(|i| {
                (
                    "disk.used_pct".to_string(),
                    labels(&[("mount", &format!("/m{}", chunk * 500 + i))]),
                )
            })
            .collect();
        judge_into(&windows, &rules, &message(0xA, chunk + 1, points));
    }
    let (series, refused) = windows.cluster_stats(cluster);
    assert_eq!(series, 12 + 5, "A holds its quota of 12, B its five");
    assert_eq!(
        windows.series_of_server(cluster, Uuid::from_u128(0xA)),
        12,
        "A stops at its quota"
    );
    assert_eq!(
        windows.series_of_server(cluster, Uuid::from_u128(0xB)),
        5,
        "B kept all five"
    );
    assert_eq!(refused, 20_000 - 12);
    assert_eq!(windows.quota_refused(cluster), refused, "all by the quota");
    windows.assert_consistent();
    // B's third sample reports over three samples: nothing was reset
    let asked = judge_into(&windows, &rules, &message(0xB, 3, b_points()));
    assert_eq!(asked.len(), 5);
    assert!(asked.iter().all(|(_, a)| *a == Some(1.0)), "{asked:?}");
    assert_eq!(
        windows
            .samples_of(
                cluster,
                &SeriesRef {
                    server_id: Uuid::from_u128(0xB),
                    metric_key: "disk.used_pct",
                    dim_hash: &compute_dim_hash(&labels(&[("mount", "/data")])),
                }
            )
            .len(),
        3
    );
    assert_eq!(
        windows.cluster_stats(cluster).1,
        refused,
        "B was not refused"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn evaluate_gives_windows_only_to_the_metrics_the_rules_of_its_cluster_name() {
    let w = world().await;
    let windows = ClusterWindows::new();
    let cluster = w.id("cluster_id");
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let tel = |seq| {
        w.telemetry(
            "server_id",
            seq,
            &[
                ("cpu.total", &[], 1.0),
                ("net.rx", &[("if", "eth0")], 5.0),
                ("proc.count", &[], 7.0),
            ],
        )
    };
    for seq in 1..=4 {
        evaluate(
            &w.biz_pool,
            &w.met_pool,
            &windows,
            &w.client,
            &tel(seq),
            std::slice::from_ref(&rule),
        )
        .await
        .unwrap();
    }
    assert_eq!(windows.stats().series, 1, "cpu.total only");
    assert_eq!(windows.cluster_stats(cluster), (1, 0));
    // with no rule at all, no window
    let windows = ClusterWindows::new();
    evaluate(&w.biz_pool, &w.met_pool, &windows, &w.client, &tel(5), &[])
        .await
        .unwrap();
    assert_eq!(windows.stats().series, 0);
}
