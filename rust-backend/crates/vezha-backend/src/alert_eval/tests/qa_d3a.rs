//! VEZHA-34 D3a independent QA: what pins the moved alerting rules FROM THE BACKEND SIDE.
//!
//! The developer's planted failures found two mutants of `vezha_domain::alerting` that NO old test of the backend caught
//! (P6: the breach distance measured from the wrong threshold; P11: the text of the advisory lock name). This file adds
//! the backend-side tests that do:
//!
//! * P6: the worst breach of one rule, through `judge_message` (the production loop), for rules stored in a way that makes
//!   the two thresholds of a rule tell apart. For a rule stored the normal way (warn inside crit) the distance from the
//!   crit threshold and from the warn threshold order the breaches alike, so the mutant is invisible to every test that uses
//!   a valid rule: it shows only for a rule stored with warn PAST crit (the API refuses one since VEZHA-115, but rules stored
//!   before still exist: "the evaluator is unchanged") and for a rule whose critical level is off with a threshold left in
//!   the column;
//! * P11: the lock name, from the database side: the holder spells the name BY HAND (not through `cooldown_lock_name`, which
//!   is what every older test of the lock did, so they agree with any text) and the evaluator must wait for it;
//! * the golden values of `compute_dim_hash` (VEZHA-34 D3a2 prerequisite: the hash is stored in `incidents.metadata_json` and
//!   compared with a recomputed one for the cooldown and for auto-resolve, so a change of the function is a migration).
//!
//! A child module of the evaluator tests.

use super::*;
use crate::pg_pool::PoolConfig;
use std::time::Duration;

fn message(points: &[(&str, f64)]) -> TelemetryAccepted {
    TelemetryAccepted {
        server_id: Uuid::from_u128(0x11),
        cluster_id: Some(Uuid::from_u128(0x12)),
        session_id: "s".to_string(),
        seq: 1,
        metrics: points
            .iter()
            .map(|(mount, value)| MetricPoint {
                metric_key: "cpu.total".to_string(),
                labels: labels(&[("mount", mount)]),
                value: *value,
            })
            .collect(),
    }
}

fn rule_of(comparator: &str, warn: (bool, i32), crit: (bool, i32)) -> EvaluatorRule {
    let mut rule = rule_with(comparator, None, None);
    rule.warn_enabled = warn.0;
    rule.warn_threshold = warn.1;
    rule.crit_enabled = crit.0;
    rule.crit_threshold = crit.1;
    rule
}

/// The breach `judge_message` keeps for the rule: `(severity, value, mount)`.
fn kept(rule: &EvaluatorRule, points: &[(&str, f64)]) -> Option<(Severity, f64, String)> {
    let (triggers, _) = judge_message(std::slice::from_ref(rule), &message(points), |metric, _| {
        Some(metric.value)
    });
    let t = triggers.get(&rule.id)?;
    let mount = points
        .iter()
        .map(|(mount, _)| *mount)
        .find(|mount| compute_dim_hash(&labels(&[("mount", *mount)])) == t.dim_hash)
        .expect("the dimension of the kept breach is one of the message's")
        .to_string();
    Some((t.severity, t.avg_value, mount))
}

#[test]
fn qa_d3a_the_worst_breach_comes_from_the_threshold_of_the_level_each_breach_reached() {
    // (rule, the label sets of the message, the winner). Each case is also run with the points in the other order.
    type Case = (
        EvaluatorRule,
        Vec<(&'static str, f64)>,
        (Severity, f64, &'static str),
    );
    let cases: Vec<Case> = vec![
        // a rule stored the normal way: the larger average wins whichever threshold is used (control)
        (
            rule_of("Above", (true, 80), (true, 95)),
            vec![("/a", 99.0), ("/b", 96.0)],
            (Severity::Crit, 99.0, "/a"),
        ),
        // warn PAST crit, Above 95 / 80 (stored before VEZHA-115): both breaches are critical (>= 80); the distance is from
        // 80: /a 1, /b 20. Measured from the warning threshold it would be /a 14, /b 5 and /a would win.
        (
            rule_of("Above", (true, 95), (true, 80)),
            vec![("/a", 81.0), ("/b", 100.0)],
            (Severity::Crit, 100.0, "/b"),
        ),
        // the same, Below 10 / 20: critical at or under 20; /a is 1 away, /b 17 away (from 10 they would be 9 and 7)
        (
            rule_of("Below", (true, 10), (true, 20)),
            vec![("/a", 19.0), ("/b", 3.0)],
            (Severity::Crit, 3.0, "/b"),
        ),
        // the warning level alone, the critical one OFF with a threshold left in the column (95): the distance is from 80,
        // /a 2, /b 10. From the stored critical threshold it would be 13 and 5, and /a would win.
        (
            rule_of("Above", (true, 80), (false, 95)),
            vec![("/a", 82.0), ("/b", 90.0)],
            (Severity::Warn, 90.0, "/b"),
        ),
        // Below 20, critical off with 5 stored: /a 5 away, /b 15 away (from 5: 10 and 0)
        (
            rule_of("Below", (true, 20), (false, 5)),
            vec![("/a", 15.0), ("/b", 5.0)],
            (Severity::Warn, 5.0, "/b"),
        ),
        // severity first, even against a larger distance of the lower level (/a is 1 past 95, /b is 14.9 past 80)
        (
            rule_of("Above", (true, 80), (true, 95)),
            vec![("/a", 96.0), ("/b", 94.9)],
            (Severity::Crit, 96.0, "/a"),
        ),
        (
            rule_of("Above", (true, 80), (false, 95)),
            vec![("/a", 81.0), ("/b", 1.0e6)],
            (Severity::Warn, 1.0e6, "/b"),
        ),
    ];
    for (rule, points, (severity, value, mount)) in cases {
        let mut reversed = points.clone();
        reversed.reverse();
        for order in [points, reversed] {
            assert_eq!(
                kept(&rule, &order),
                Some((severity, value, mount.to_string())),
                "{} warn {} {} crit {} {} in the order {order:?}",
                rule.comparator,
                rule.warn_enabled,
                rule.warn_threshold,
                rule.crit_enabled,
                rule.crit_threshold
            );
        }
    }
}

#[test]
fn qa_d3a_the_dimension_hash_golden_values() {
    // The dimension hash is the first 8 bytes of SHA-256 of `key=value` pairs sorted by key (byte order) and joined with `,`,
    // as 16 lower case hex digits; the empty label set is the text `default`. It is stored in `incidents.metadata_json` and
    // compared with the hash of the next message, so any change of the algorithm or the field order is a migration of the
    // open incidents (a duplicate incident at the next breach and an incident that auto-resolve can no longer close).
    // The expected values were computed OUTSIDE the code (`printf '%s' '<pairs>' | sha256sum | cut -c1-16`).
    #[allow(clippy::type_complexity)]
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![], "default"),
        (vec![("mount", "/")], "ad5c8b8f9b354048"),
        (vec![("mount", "/data")], "b5818d62dc9caa16"),
        (vec![("b", "2"), ("a", "1")], "06beefe2b477ff1d"), // `a=1,b=2`; the first byte is below 0x10: zero padded
        (vec![("a", "1"), ("b", "2")], "06beefe2b477ff1d"),
        (vec![("a", "1"), ("b", "2"), ("c", "3")], "d0c269c2d82d22a3"),
        (
            vec![("mount", "/"), ("device", "/dev/sda1")],
            "7af70cb5924e3a56",
        ), // `device=/dev/sda1,mount=/`
        (vec![("a", "")], "96a36cea6c5e5424"),
        (vec![("", "")], "380918b946a52664"), // `=`: it is not the empty set
        (vec![("", "x")], "77c63887035d6a8d"),
        (vec![("B", "1"), ("a", "1")], "55fb6347f7147a18"), // `B=1,a=1`: byte order, upper case first
        (vec![("a", "1"), ("B", "1")], "55fb6347f7147a18"),
        (vec![("z", "2"), ("\u{e9}", "1")], "4a3d0f883bf62600"), // `z=2,é=1`: é is 0xC3 0xA9
        (vec![("mount", "/donn\u{e9}es")], "7d2cc9ba8c028db3"),
        (vec![("10", "x"), ("9", "y")], "a39eb59f8e6d8a52"), // `10=x,9=y`: text order, not numeric
        // the separators are not escaped: this label set and `a=1,b=2` are the same text. A documented property of the
        // stored hash (a collision, `qa112` knows of it), pinned as it is, not endorsed: changing it is a migration
        (vec![("a", "1,b=2")], "06beefe2b477ff1d"),
        (vec![("k", "a\nb")], "8bdde7c32dbcf032"),
        (
            vec![
                ("host", "db-01"),
                ("region", "eu-west-1"),
                ("service", "api"),
                ("zone", "a"),
                ("env", "prod"),
                ("tier", "3"),
                ("version", "1.2.3"),
                ("team", "sre"),
            ],
            // `env=prod,host=db-01,region=eu-west-1,service=api,team=sre,tier=3,version=1.2.3,zone=a`
            "86d37f1cda62a655",
        ),
    ];
    for (pairs, expected) in &cases {
        assert_eq!(
            compute_dim_hash(&labels(pairs)),
            *expected,
            "{pairs:?} (every order of the pairs gives one answer: the map has none)"
        );
    }
    let long = "x".repeat(1000);
    assert_eq!(
        compute_dim_hash(&labels(&[("k", long.as_str())])),
        "f09f85057cab2015"
    );
    // the shape: 16 lower case hex digits, or `default`
    for (pairs, _) in &cases {
        let hash = compute_dim_hash(&labels(pairs));
        assert!(
            hash == "default"
                || (hash.len() == 16
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            "{hash}"
        );
    }
}

async fn pool_of(url: &str, label: &str, places: usize) -> PgPool {
    PgPool::with_config(url, label, PoolConfig::new(places))
        .await
        .expect("a pool")
}

/// A holder takes the advisory lock `name` the way a replica of another build does (a session lock on
/// `hashtextextended(name, 0)`); the production firing `fire` must then wait in its try-lock loop, and so is still running and
/// has stored nothing a moment later. With a different name text it would not wait: it would store its incident at once.
async fn the_evaluator_waits_for_the_holder_of(
    w: &World,
    name: &str,
    fire: impl std::future::Future<Output = ()> + Send + 'static,
) {
    let holder = connect_postgres(w._db.url(), "qa-d3a-holder")
        .await
        .unwrap();
    let held: bool = holder
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap()
        .get(0);
    assert!(held);
    let task = tokio::spawn(fire);
    crate::alert_pipeline::wait_for(
        "the evaluator to wait for the lock the holder took by the documented name",
        || async {
            w.count(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND pid <> pg_backend_pid() AND state <> 'idle' \
                 AND query LIKE '%pg_try_advisory_xact_lock%'",
            )
            .await
                == 1
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !task.is_finished(),
        "the evaluator did not wait: it does not take the lock the holder holds by the documented name {name}"
    );
    assert_eq!(w.count("SELECT count(*) FROM incidents").await, 0);
    task.abort();
    let _ = task.await;
    holder
        .query_one(
            "SELECT pg_advisory_unlock(hashtextextended($1, 0))",
            &[&name],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_d3a_a_holder_that_spells_the_lock_name_by_hand_excludes_the_evaluator_for_a_rule_and_a_group()
 {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let (web, cluster) = (w.id("server_id"), w.id("cluster_id"));

    // a standalone rule: `vezha:alert-cooldown:<cluster>:<server>:rule:<rule>:<dimension hash>`, written out here
    let rule_name = format!(
        "vezha:alert-cooldown:{cluster}:{web}:rule:{}:default",
        rule.id
    );
    let biz = pool_of(w._db.url(), "qa-d3a-rule", 1).await;
    let fire = {
        let (biz, met, nats, rule) = (biz.clone(), w.met_pool.clone(), w.bus.clone(), rule.clone());
        async move {
            fire_incident(
                &biz,
                &met,
                &nats,
                &rule,
                web,
                cluster,
                Severity::Warn,
                90.0,
                "default",
            )
            .await;
        }
    };
    the_evaluator_waits_for_the_holder_of(&w, &rule_name, fire).await;

    // a group: `vezha:alert-cooldown:<cluster>:<server>:group:<group>`
    let group = AlertRuleGroup {
        id: Uuid::new_v4(),
        user_id: w.id("owner_user_id"),
        name: "g".to_string(),
        cooldown_seconds: 600,
        channels_json: None,
    };
    let group_name = format!("vezha:alert-cooldown:{cluster}:{web}:group:{}", group.id);
    let biz = pool_of(w._db.url(), "qa-d3a-group", 1).await;
    let fire = {
        let (biz, met, nats, rule) = (biz.clone(), w.met_pool.clone(), w.bus.clone(), rule.clone());
        async move {
            let breach = trigger(&rule, Severity::Crit, 99.0);
            fire_group_incident(&biz, &met, &nats, &group, &[&breach], web, cluster).await;
        }
    };
    the_evaluator_waits_for_the_holder_of(&w, &group_name, fire).await;
}

#[test]
fn qa_d3a_nothing_with_a_cfg_test_attribute_sits_above_the_tests_module_of_the_evaluator() {
    // The trap the D3a developer fell into: `tl111`, `t_alert` and `notify::retry_tests` take "the production part" of
    // `alert_eval.rs` as the text before its FIRST `cfg(test)` attribute. A `cfg(test)` import near the top of the file (to
    // import the names only the tests use), or even a COMMENT that spells the attribute, cuts that "production part" down to
    // the import block, and the scans then pass or fail for the wrong reason. Test-only imports go in `alert_eval/tests.rs`.
    // This fails with the reason instead of leaving the next developer to read three unrelated scan failures.
    let source = include_str!("../../alert_eval.rs");
    let marker = ["#[cfg(", "test)]"].concat();
    let first = source.find(&marker).expect("the tests module is declared");
    let after = &source[first + marker.len()..];
    assert!(
        after.trim_start().starts_with("mod tests;"),
        "the first cfg(test) attribute of alert_eval.rs is not the one of `mod tests;`: the source scans of the evaluator \
         tests read the text before it as the production part (see alert_eval/tests/qa_d3a.rs)"
    );
    let before = &source[..first];
    for needle in [
        "async fn fire_incident(",
        "async fn resolve_stale_incidents(",
        // (`judge_message` and `compute_dim_hash` were the far-end functions of this list until D3a2 moved them to the domain
        // crate; `spawn_offline_watch` is the function nearest the end of the production part now: the malformed-filter log
        // moved to `alert_eval/malformed_filter.rs` with E-INC, the evaluator being at the size limit of the arch gate)
        "fn spawn_offline_watch(",
        "judge_message(",
    ] {
        assert!(
            before.contains(needle),
            "`{needle}` is not in the production part of alert_eval.rs"
        );
    }
    assert_eq!(
        source.matches(&marker).count(),
        1,
        "one cfg(test) attribute in alert_eval.rs"
    );
}
