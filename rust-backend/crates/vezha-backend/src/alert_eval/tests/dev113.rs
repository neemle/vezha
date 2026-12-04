//! VEZHA-113: ONE effective cooldown for firing and for auto-resolve, and ONE documented lifetime
//! for an incident that has no rule.
//!
//! Before: firing clamped the cooldown to at least 60 s (`rule.cooldown_seconds.max(60)`) while
//! auto-resolve used the raw `cooldown_seconds` of the rule, so a rule with a 10 s cooldown closed
//! its incident 10 s after it started although the same rule could not fire again for 60 s; and
//! the incident of a rule that was deleted closed after a literal 300 in two places of the
//! resolve query.
//!
//! No test here sleeps: the age of an incident is set with an `UPDATE` of `started_at` (the
//! database clock is the only clock the evaluator reads, `NOW()`), and the edges are placed 20 s
//! either side of the window, so a loaded host cannot move an incident across one.
//!
//! A child module of the evaluator tests (shares `world()`, `fire_incident`,
//! `resolve_stale_incidents`).

use super::*;

/// How far either side of a window the incidents of these tests are placed.
const MARGIN_SECS: i32 = 20;

async fn age_all(w: &World, secs: i32) {
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - make_interval(secs => $1), last_notified_at = NOW() - make_interval(secs => $1)",
            &[&f64::from(secs)],
        )
        .await
        .unwrap();
}

async fn fire_rule(w: &World, rule: &EvaluatorRule) {
    fire_incident(
        &w.biz_pool,
        &w.met_pool,
        &w.bus,
        rule,
        w.id("server_id"),
        w.id("cluster_id"),
        Severity::Warn,
        90.0,
        "default",
    )
    .await;
}

/// One auto-resolve pass of a message that found `rule` clear on its default dimension.
async fn resolve_clear(w: &World, rule: &EvaluatorRule) {
    let mut verdicts = Verdicts::default();
    verdicts.record(rule.id, "default", false);
    let telemetry = w.telemetry("server_id", 1, &[]);
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn firing_and_auto_resolve_hold_the_same_window_for_cooldowns_of_10_60_and_600_seconds() {
    let w = world().await;
    // (the rule's cooldown, the window both sides must use)
    for (cooldown, window) in [(10, 60), (60, 60), (600, 600)] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        let rule = w
            .rule("cpu.total", "Above", Some(80), None, cooldown, None)
            .await;
        fire_rule(&w, &rule).await;
        assert_eq!(w.count("SELECT count(*) FROM incidents").await, 1);

        // inside the window: firing is still held back AND the clear metric closes nothing
        age_all(&w, window - MARGIN_SECS).await;
        fire_rule(&w, &rule).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            1,
            "cooldown {cooldown}: firing is held back for {window} s"
        );
        resolve_clear(&w, &rule).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
                .await,
            1,
            "cooldown {cooldown}: auto-resolve waits the same {window} s as firing (an incident \
             {} s old must stay open)",
            window - MARGIN_SECS
        );

        // past the window: the incident closes and the rule may fire again
        age_all(&w, window + MARGIN_SECS).await;
        resolve_clear(&w, &rule).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
                .await,
            1,
            "cooldown {cooldown}: closed once past {window} s"
        );
        fire_rule(&w, &rule).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents").await,
            2,
            "cooldown {cooldown}: fires again once past {window} s"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_with_no_rule_closes_after_the_orphan_grace_whatever_the_metric_does() {
    // The incident of a deleted rule, a group incident (its metadata carries no rule id) and an
    // incident without readable metadata have no rule whose cooldown could be asked: they close
    // 300 s after they started (the named, documented grace), with the verdicts of the message
    // irrelevant. 280 s is inside, 320 s past.
    let w = world().await;
    let cluster = w.id("cluster_id");
    let web = w.id("server_id");
    let gone = Uuid::new_v4();
    let group = Uuid::new_v4();
    for (name, metadata) in [
        (
            "deleted rule",
            Some(format!(
                r#"{{"rule_id":"{gone}","metric_key":"cpu.total","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#
            )),
        ),
        (
            "group incident",
            Some(format!(r#"{{"group_id":"{group}"}}"#)),
        ),
        ("no metadata", None),
    ] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                        started_at, metadata_json)
                 VALUES (gen_random_uuid(), $1, $2, 't', 'MetricAlert', 'Warning', false, NOW(), $3)",
                &[&cluster, &web, &metadata],
            )
            .await
            .unwrap();
        let telemetry = w.telemetry("server_id", 1, &[]);
        let verdicts = Verdicts::default();

        age_all(&w, 300 - MARGIN_SECS).await;
        resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
                .await,
            1,
            "{name}: 280 s old stays open"
        );
        age_all(&w, 300 + MARGIN_SECS).await;
        resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
        assert_eq!(
            w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
                .await,
            1,
            "{name}: 320 s old is closed"
        );
    }
}

// ---------------------------------------------------------------------------
// The pure rules (no database, no clock: the age of the incident is the argument)
// ---------------------------------------------------------------------------

#[test]
fn the_effective_cooldown_is_what_is_configured_and_at_least_sixty_seconds() {
    for (configured, effective) in [
        (i32::MIN, 60),
        (-5, 60),
        (0, 60),
        (1, 60),
        (10, 60),
        (59, 60),
        (60, 60),
        (61, 61),
        (600, 600),
        (86_400, 86_400),
        (i32::MAX, i32::MAX),
    ] {
        assert_eq!(
            effective_cooldown_secs(configured),
            effective,
            "{configured}"
        );
    }
    assert_eq!(MIN_COOLDOWN_SECS, 60);
}

#[test]
fn auto_resolve_uses_the_effective_cooldown_of_the_rule_for_10_60_and_600_seconds() {
    // (the rule's cooldown, the window): the incident closes strictly past the window
    for (cooldown, window) in [(10, 60.0), (60, 60.0), (600, 600.0)] {
        let rule = Some(cooldown);
        assert!(!is_past_resolve_window(0.0, rule), "{cooldown}: new");
        assert!(
            !is_past_resolve_window(window - 0.5, rule),
            "{cooldown}: {} s is inside the window",
            window - 0.5
        );
        assert!(
            !is_past_resolve_window(window, rule),
            "{cooldown}: exactly {window} s is not past it (strict, as before)"
        );
        assert!(
            is_past_resolve_window(window + 0.5, rule),
            "{cooldown}: {} s is past the window",
            window + 0.5
        );
    }
    // the cooldowns below the minimum all share the one window of firing
    for cooldown in [i32::MIN, -1, 0, 1, 10, 59] {
        assert!(!is_past_resolve_window(59.5, Some(cooldown)), "{cooldown}");
        assert!(is_past_resolve_window(60.5, Some(cooldown)), "{cooldown}");
    }
}

#[test]
fn an_incident_with_no_rule_follows_the_orphan_grace_of_300_seconds() {
    assert_eq!(ORPHAN_GRACE_SECS, 300);
    assert_eq!(resolve_window_secs(None), 300);
    assert!(!is_past_resolve_window(299.5, None));
    assert!(!is_past_resolve_window(300.0, None));
    assert!(is_past_resolve_window(300.5, None));
    // a rule that exists never gets the grace
    assert_eq!(resolve_window_secs(Some(10)), 60);
    assert_eq!(resolve_window_secs(Some(600)), 600);
}

#[test]
fn firing_and_auto_resolve_ask_the_same_function_for_the_window_of_a_rule() {
    // For every stored cooldown the rule fires again exactly when its incident may be closed:
    // the window of the one is the window of the other.
    for cooldown in [i32::MIN, -1, 0, 1, 10, 59, 60, 61, 300, 600, 86_400] {
        assert_eq!(
            resolve_window_secs(Some(cooldown)),
            effective_cooldown_secs(cooldown),
            "{cooldown}"
        );
    }
}
