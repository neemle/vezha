//! VEZHA-113 QA: the edges the dev tests leave to the 20 s margins, and the proof that valid
//! traffic is untouched.
//!
//! * `valid_traffic_keeps_the_window_it_had_before_this_ticket`: a differential test against the
//!   window the resolve query used to compute (`COALESCE(ar.cooldown_seconds, 300)`, raw), for
//!   every cooldown of 60 s or more and for the orphan: the same window, the same strict edge.
//! * `no_window_is_computed_outside_the_one_function`: a scan of `alert_eval.rs` (comments
//!   excluded): no raw `.max(60)`, no second `60`, only the three known `300`, and the firing
//!   paths, the snapshot copy and the resolve all name `effective_cooldown_secs`.
//! * `an_age_that_cannot_be_trusted_never_closes_an_incident`: NaN, negative (clock skew) ages.
//! * `the_age_of_the_database_clock_agrees_with_the_where_clause_it_replaced_at_every_edge`: the
//!   old predicate (`started_at < NOW() - make_interval(...)`) and the new one
//!   (`EXTRACT(EPOCH FROM NOW() - started_at) > window`) are evaluated in ONE statement (one
//!   `NOW()`), at 1 s inside, exactly on and 1 s past the window, up to `i32::MAX`.
//! * `an_incident_whose_age_cannot_be_read_or_lies_in_the_future_stays_open`: NULL `started_at`
//!   and a `started_at` in the future (skew), for a rule and for the orphan path.
//! * `a_stored_cooldown_of_zero_negative_or_huge_resolves_on_the_clamped_window`: the DB column
//!   has no CHECK, so 0, a negative value and `i32::MAX` can be stored.
//!
//! No test here sleeps and none reads the wall clock: the age is an argument or is set on the
//! database clock with margins of 20 s.

use super::*;

const OPEN: &str = "SELECT count(*) FROM incidents WHERE ended_at IS NULL";

/// The window the resolve query used before VEZHA-113: the RAW cooldown of the rule, 300 s when
/// there was no rule.
fn legacy_resolve_window(rule_cooldown: Option<i32>) -> f64 {
    f64::from(rule_cooldown.unwrap_or(300))
}

#[test]
fn valid_traffic_keeps_the_window_it_had_before_this_ticket() {
    // a rule with a cooldown of 60 s or more: window and strict edge are the old ones
    for cooldown in [
        60,
        61,
        62,
        119,
        120,
        299,
        300,
        301,
        599,
        600,
        3_600,
        86_400,
        i32::MAX,
    ] {
        let old = legacy_resolve_window(Some(cooldown));
        assert_eq!(f64::from(resolve_window_secs(Some(cooldown))), old);
        for age in [0.0, old - 1.0, old - 0.001, old] {
            assert!(
                !is_past_resolve_window(age, Some(cooldown)),
                "{cooldown} @ {age}"
            );
        }
        for age in [old + 0.001, old + 1.0, old * 2.0] {
            assert!(
                is_past_resolve_window(age, Some(cooldown)),
                "{cooldown} @ {age}"
            );
        }
    }
    // the orphan: the old literal, in both sites of the old query
    assert_eq!(
        f64::from(resolve_window_secs(None)),
        legacy_resolve_window(None)
    );
    assert_eq!(ORPHAN_GRACE_SECS, 300);
    for (age, closed) in [(299.999, false), (300.0, false), (300.001, true)] {
        assert_eq!(is_past_resolve_window(age, None), closed, "orphan @ {age}");
    }
    // the ONLY cooldowns whose window moved are the ones below the minimum, and they moved to the
    // minimum, not anywhere else
    for cooldown in [i32::MIN, -1, 0, 1, 10, 30, 59] {
        assert_eq!(resolve_window_secs(Some(cooldown)), 60, "{cooldown}");
        assert_ne!(
            f64::from(resolve_window_secs(Some(cooldown))),
            legacy_resolve_window(Some(cooldown))
        );
    }
}

/// The body of `signature` in `src`: up to the next top-level `fn`.
fn body_of<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src.find(signature).unwrap_or_else(|| panic!("{signature}"));
    let rest = &src[start + signature.len()..];
    // (`\npub fn `: the window functions moved to the domain crate, where they are public, VEZHA-34 D3a)
    let end = ["\nasync fn ", "\nfn ", "\npub fn ", "\n#[cfg(test)]"]
        .iter()
        .filter_map(|next| rest.find(next))
        .min()
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn no_window_is_computed_outside_the_one_function() {
    // Every window of the evaluator comes out of `effective_cooldown_secs` or is the named
    // orphan grace: a raw `.max(60)`, a second `60` or a literal `300` in the code (comments
    // excluded) is a second definition of the cooldown, which is the defect of VEZHA-113.
    // the window definitions moved to the domain crate (VEZHA-34 D3a): the scan reads the evaluator AND
    // the module they went to, or it would go blind exactly where the rule now lives
    let src = concat!(
        include_str!("../../alert_eval.rs"),
        "\n",
        include_str!("../../../../vezha-domain/src/alerting.rs")
    );
    let code: Vec<&str> = src
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    // a needle that is a number matches only as a whole token (not inside 3600 or 600_u32)
    let with = |needle: &str| -> Vec<&str> {
        let number = needle.chars().all(|c| c.is_ascii_digit());
        code.iter()
            .copied()
            .filter(|line| {
                if !number {
                    return line.contains(needle);
                }
                line.match_indices(needle).any(|(at, _)| {
                    let word = |c: char| c.is_alphanumeric() || c == '_';
                    let before = line[..at].chars().next_back().is_some_and(word);
                    let after = line[at + needle.len()..].chars().next().is_some_and(word);
                    !before && !after
                })
            })
            .collect()
    };
    assert!(with(".max(60)").is_empty(), "a raw clamp of 60 s");
    assert!(with("cooldown_seconds.max(").is_empty(), "a raw clamp");
    assert_eq!(
        with(".max(MIN_COOLDOWN_SECS)").len(),
        1,
        "one clamp, in the one function"
    );
    assert_eq!(
        with("60").len(),
        1,
        "a literal 60 outside MIN_COOLDOWN_SECS: {:?}",
        with("60")
    );
    // the 300 left: the orphan grace, and the two `unwrap_or(300)` that mirror the column
    // DEFAULT 300 of `alert_rules.cooldown_seconds` when a row cannot be read
    let literal_300 = with("300");
    assert_eq!(literal_300.len(), 3, "{literal_300:?}");
    assert_eq!(
        literal_300
            .iter()
            .filter(|line| line.contains("const ORPHAN_GRACE_SECS: i32 = 300;"))
            .count(),
        1
    );
    assert_eq!(
        literal_300
            .iter()
            .filter(|line| line.contains(r#"try_get("cooldown_seconds").unwrap_or(300)"#))
            .count(),
        2
    );
    // the three firing paths and the resolve go through the one function
    for signature in [
        "async fn fire_incident(",
        "async fn fire_group_incident(",
        "async fn copy_metric_snapshots(",
        "fn resolve_window_secs(",
    ] {
        assert!(
            body_of(src, signature).contains("effective_cooldown_secs"),
            "{signature} does not ask effective_cooldown_secs"
        );
    }
    // and the resolve query no longer decides the window in SQL
    let resolve = body_of(src, "async fn resolve_stale_incidents(");
    assert!(
        !resolve.contains("make_interval"),
        "a window decided in SQL"
    );
    // E-INC-3 (QF-7): the call of `is_past_resolve_window` moved to `ActiveIncident::past_window` (stored.rs), which
    // the resolve asks per incident
    assert!(resolve.contains("incident.past_window()"));
    assert!(include_str!("../stored.rs").contains("is_past_resolve_window("));
}

#[test]
fn an_age_that_cannot_be_trusted_never_closes_an_incident() {
    for rule_cooldown in [None, Some(10), Some(60), Some(600), Some(i32::MAX)] {
        for age in [f64::NAN, f64::NEG_INFINITY, -1.0, -1e9, -0.0, 0.0] {
            assert!(
                !is_past_resolve_window(age, rule_cooldown),
                "{rule_cooldown:?} @ {age}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_age_of_the_database_clock_agrees_with_the_where_clause_it_replaced_at_every_edge() {
    let w = world().await;
    let cooldowns: Vec<i64> = vec![60, 61, 300, 301, 600, 3_600, 86_400, i64::from(i32::MAX)];
    // one statement = one NOW(): `started` is `window + offset` seconds before it
    let rows = w
        .biz
        .query(
            "SELECT s.cd, s.off, \
                    (s.started < NOW() - make_interval(secs => s.cd::DOUBLE PRECISION)) AS legacy, \
                    (EXTRACT(EPOCH FROM (NOW() - s.started))::DOUBLE PRECISION \
                       > s.cd::DOUBLE PRECISION) AS current \
             FROM (SELECT cd, off, \
                          NOW() - make_interval(secs => (cd + off)::DOUBLE PRECISION) AS started \
                   FROM unnest($1::INT8[]) AS cd, unnest(ARRAY[-1, 0, 1]::INT8[]) AS off) s",
            &[&cooldowns],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), cooldowns.len() * 3);
    for row in rows {
        let cd: i64 = row.get("cd");
        let off: i64 = row.get("off");
        let legacy: bool = row.get("legacy");
        let current: bool = row.get("current");
        assert_eq!(legacy, current, "cooldown {cd}, {off:+} s");
        assert_eq!(
            current,
            off > 0,
            "cooldown {cd}: strictly past only at +1 s, not at {off:+} s"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_incident_whose_age_cannot_be_read_or_lies_in_the_future_stays_open() {
    let w = world().await;
    let cluster = w.id("cluster_id");
    let web = w.id("server_id");
    let rule = w.rule("cpu.total", "Above", Some(80), None, 10, None).await;
    let rule_meta = format!(
        r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#,
        rule.id
    );
    let gone_meta = format!(
        r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#,
        Uuid::new_v4()
    );
    let insert = |started: &'static str, metadata: String| {
        let w = &w;
        async move {
            let id = Uuid::new_v4();
            w.biz
                .execute(
                    &format!(
                        "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity,
                                                is_global, started_at, metadata_json)
                         VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false, {started}, $4)"
                    ),
                    &[&id, &cluster, &web, &metadata],
                )
                .await
                .unwrap();
            id
        }
    };
    let null_rule = insert("NULL", rule_meta.clone()).await;
    let null_orphan = insert("NULL", gone_meta.clone()).await;
    let future_rule = insert("NOW() + interval '1 hour'", rule_meta.clone()).await;
    let future_orphan = insert("NOW() + interval '1 hour'", gone_meta.clone()).await;
    // not vacuous: the same two incidents, readable and old, do close in the same pass
    let old_rule = insert("NOW() - interval '400 seconds'", rule_meta).await;
    let old_orphan = insert("NOW() - interval '400 seconds'", gone_meta).await;

    let mut verdicts = Verdicts::default();
    verdicts.record(rule.id, "default", false);
    let telemetry = w.telemetry("server_id", 1, &[]);
    resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;

    let ended: Vec<Uuid> = w
        .biz
        .query("SELECT id FROM incidents WHERE ended_at IS NOT NULL", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("id"))
        .collect();
    let mut ended_sorted = ended.clone();
    ended_sorted.sort();
    let mut expected = vec![old_rule, old_orphan];
    expected.sort();
    assert_eq!(
        ended_sorted, expected,
        "only the two readable, old incidents close"
    );
    for open in [null_rule, null_orphan, future_rule, future_orphan] {
        assert!(!ended.contains(&open), "{open} must stay open");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stored_cooldown_of_zero_negative_or_huge_resolves_on_the_clamped_window() {
    let w = world().await;
    let cluster = w.id("cluster_id");
    let web = w.id("server_id");
    // (stored cooldown, is an incident 80 s old closed?): 0 and negative are the 60 s minimum,
    // i32::MAX is 68 years
    for (cooldown, closed_at_80) in [(0, true), (-5, true), (i32::MAX, false)] {
        w.biz
            .batch_execute("DELETE FROM incident_events; DELETE FROM incidents;")
            .await
            .unwrap();
        let rule = w
            .rule("cpu.total", "Above", Some(80), None, cooldown, None)
            .await;
        let metadata = format!(
            r#"{{"rule_id":"{}","metric_key":"cpu.total","avg_value":90.0,"threshold":80,"dim_hash":"default"}}"#,
            rule.id
        );
        let id = Uuid::new_v4();
        w.biz
            .execute(
                "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                        started_at, metadata_json)
                 VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false, NOW() - interval '40 seconds', $4)",
                &[&id, &cluster, &web, &metadata],
            )
            .await
            .unwrap();
        let mut verdicts = Verdicts::default();
        verdicts.record(rule.id, "default", false);
        let telemetry = w.telemetry("server_id", 1, &[]);
        resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
        assert_eq!(
            w.count(OPEN).await,
            1,
            "cooldown {cooldown}: 40 s is inside the 60 s minimum"
        );

        w.biz
            .execute(
                "UPDATE incidents SET started_at = NOW() - interval '80 seconds', last_notified_at = NOW() - interval '80 seconds'",
                &[],
            )
            .await
            .unwrap();
        resolve_stale_incidents(&w.biz_pool, &w.met_pool, &w.bus, &telemetry, &verdicts).await;
        assert_eq!(
            w.count(OPEN).await,
            if closed_at_80 { 0 } else { 1 },
            "cooldown {cooldown}: an incident 80 s old"
        );
    }
}
