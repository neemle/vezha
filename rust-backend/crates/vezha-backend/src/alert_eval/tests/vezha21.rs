//! VEZHA-21: the in-memory window under the evaluator.
//!
//! The decisions of the evaluator (what fires, what resolves) are made from two things per
//! message: the `triggers` (the worst breach of each rule) and the `Verdicts` (every rule and
//! dimension that was found breaching or clear). Both are built by `judge_message` from the
//! windowed average of each metric. The first test replays generated messages through the
//! Redis window (`alert_window::legacy`, on the Redis stub) and through the memory window,
//! feeds each answer to the SAME `judge_message`, and compares what it decides. The cooldown
//! and the auto-resolve window are read from the database by code this change does not touch,
//! from those two values.
//!
//! A child module of the evaluator tests (shares `rule_with`, `labels`, `world()`).

use super::*;
use crate::alert_window::harness::{Both, Rng, stream};
use std::collections::VecDeque;

fn rules() -> Vec<AlertRule> {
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
        .rules
        .iter()
        .map(|(id, verdict)| {
            let mut breaching: Vec<String> = verdict.breaching.iter().cloned().collect();
            let mut clear: Vec<String> = verdict.clear.iter().cloned().collect();
            breaching.sort();
            clear.sort();
            (*id, breaching, clear)
        })
        .collect();
    v.sort();
    (t, v)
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
                metrics: [
                    ("cpu.total", labels(&[])),
                    ("mem.free", labels(&[])),
                    ("disk.used_pct", labels(&[("mount", "/")])),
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
            // the Redis window answers every metric of the message first (it needs `await`)
            let mut old: VecDeque<Option<f64>> = VecDeque::new();
            for (i, metric) in telemetry.metrics.iter().enumerate() {
                old.push_back(
                    both.legacy_push(
                        i,
                        metric.value,
                        DEFAULT_WINDOW_SAMPLES,
                        &step.session,
                        step.seq,
                    )
                    .await,
                );
            }
            let (old_triggers, old_verdicts) = judge_message(&rules, &telemetry, |_, _| {
                old.pop_front().expect("one answer per metric")
            });
            let mut index = 0;
            let (new_triggers, new_verdicts) = judge_message(&rules, &telemetry, |metric, _| {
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

#[test]
fn the_horizon_of_a_cluster_is_twice_the_longest_effective_cooldown_of_its_rules() {
    let with = |cooldowns: &[i32]| -> Vec<AlertRule> {
        cooldowns
            .iter()
            .map(|c| {
                let mut r = rule_with("Above", Some(1), None);
                r.cooldown_seconds = *c;
                r
            })
            .collect()
    };
    assert_eq!(rules_horizon_secs(&[]), 120, "no rules");
    assert_eq!(rules_horizon_secs(&with(&[300])), 600);
    assert_eq!(
        rules_horizon_secs(&with(&[60, 1200, 300])),
        2400,
        "the longest"
    );
    assert_eq!(
        rules_horizon_secs(&with(&[10])),
        120,
        "raised to the 60 s minimum"
    );
    assert_eq!(rules_horizon_secs(&with(&[0, -5])), 120);
    assert_eq!(
        rules_horizon_secs(&with(&[7200])),
        3600,
        "capped at an hour"
    );
    assert_eq!(rules_horizon_secs(&with(&[i32::MAX])), 3600);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn evaluate_resizes_the_windows_of_its_cluster_when_the_rules_it_is_given_change() {
    let w = world().await;
    let windows = ClusterWindows::new();
    let cluster = w.id("cluster_id");
    let long = w
        .rule("cpu.total", "Above", Some(80), None, 1200, None)
        .await;
    let short = w.rule("cpu.total", "Above", Some(80), None, 60, None).await;
    let tel = |seq| w.telemetry("server_id", seq, &[("cpu.total", &[], 1.0)]);
    evaluate(
        &w.biz,
        &w.met,
        &windows,
        &w.client,
        &tel(1),
        std::slice::from_ref(&short),
    )
    .await
    .unwrap();
    assert_eq!(windows.retention_ms_of(cluster), 600_000, "60 s: the floor");
    // the rules reload with a cooldown that grew
    evaluate(
        &w.biz,
        &w.met,
        &windows,
        &w.client,
        &tel(2),
        std::slice::from_ref(&long),
    )
    .await
    .unwrap();
    assert_eq!(windows.retention_ms_of(cluster), 2_400_000, "twice 1200 s");
    // and shrank again: the retention follows, nothing is dropped by the change itself
    evaluate(&w.biz, &w.met, &windows, &w.client, &tel(3), &[short])
        .await
        .unwrap();
    assert_eq!(windows.retention_ms_of(cluster), 600_000);
    assert_eq!(windows.stats().series, 1);
    assert_eq!(windows.cluster_stats(cluster).1, 0, "nothing was trimmed");
}
