//! VEZHA-133 QA: the standard lifecycle of an incident (open, stay open while breaching, held by
//! the cooldown after recovery, resolve, nothing more) leaves exactly these traces: the incident
//! rows, the events, every NATS message and every notification request, ids normalised.
//!
//! The test uses only `world()` and `evaluate`, so the SAME file runs on the tip before VEZHA-133
//! (the differential run of the QA: the golden below was recorded on the branch and the test
//! passes unchanged on the tip build), i.e. a normal recovery is byte-identical to before.

use super::*;

async fn send(
    w: &World,
    windows: &ClusterWindows,
    rules: &[EvaluatorRule],
    seq: &mut u64,
    value: f64,
) {
    *seq += 1;
    let telemetry = w.telemetry("server_id", *seq, &[("cpu.total", &[], value)]);
    evaluate(&w.biz_pool, &w.met_pool, windows, &w.bus, &telemetry, rules)
        .await
        .unwrap();
}

/// The rows, events and messages so far, one line each, sorted, ids replaced.
async fn trace(w: &World, rule: &EvaluatorRule, label: &str, out: &mut Vec<String>) {
    let mut lines: Vec<String> = Vec::new();
    let incidents = w
        .biz
        .query(
            "SELECT id, title, type, severity, is_global, ended_at IS NOT NULL AS ended,
                    metadata_json FROM incidents ORDER BY started_at, id",
            &[],
        )
        .await
        .unwrap();
    let mut ids: Vec<String> = Vec::new();
    for r in &incidents {
        let id: Uuid = r.get("id");
        ids.push(id.to_string());
        lines.push(format!(
            "incident title={:?} type={} severity={} global={} ended={} metadata={}",
            r.get::<_, String>("title"),
            r.get::<_, String>("type"),
            r.get::<_, String>("severity"),
            r.get::<_, bool>("is_global"),
            r.get::<_, bool>("ended"),
            r.get::<_, Option<String>>("metadata_json")
                .unwrap_or_default(),
        ));
    }
    for r in w
        .biz
        .query("SELECT event_type, message FROM incident_events", &[])
        .await
        .unwrap()
    {
        lines.push(format!(
            "event {} {:?}",
            r.get::<_, String>("event_type"),
            r.get::<_, String>("message")
        ));
    }
    for p in w.published("vezha.").await {
        lines.push(format!("nats {} {}", p.subject, p.json()));
    }
    let mut normalised: Vec<String> = lines
        .into_iter()
        .map(|mut l| {
            for (i, id) in ids.iter().enumerate() {
                l = l.replace(id.as_str(), &format!("<incident-{}>", i + 1));
            }
            l = l.replace(&rule.id.to_string(), "<rule>");
            l = l.replace(&w.id("cluster_id").to_string(), "<cluster>");
            l = l.replace(&w.id("server_id").to_string(), "<server>");
            l.replace(&w.id("owner_user_id").to_string(), "<owner>")
        })
        .collect();
    normalised.sort();
    out.push(format!("== {label}"));
    out.extend(normalised);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_standard_lifecycle_leaves_these_exact_traces() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let rules = vec![rule.clone()];
    let windows = ClusterWindows::new();
    let mut seq = 0;
    let mut out: Vec<String> = Vec::new();

    for _ in 0..3 {
        send(&w, &windows, &rules, &mut seq, 99.0).await;
    }
    trace(&w, &rule, "opened", &mut out).await;

    for _ in 0..2 {
        send(&w, &windows, &rules, &mut seq, 99.0).await;
    }
    trace(&w, &rule, "still breaching", &mut out).await;

    // recovered, but only 100 s old: the cooldown holds it
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '100 seconds', last_notified_at = NOW() - interval '100 seconds'",
            &[],
        )
        .await
        .unwrap();
    for _ in 0..2 {
        send(&w, &windows, &rules, &mut seq, 0.0).await;
    }
    trace(&w, &rule, "recovered, inside the cooldown", &mut out).await;

    // past the cooldown: resolved
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '400 seconds', last_notified_at = NOW() - interval '400 seconds'",
            &[],
        )
        .await
        .unwrap();
    send(&w, &windows, &rules, &mut seq, 0.0).await;
    trace(&w, &rule, "resolved", &mut out).await;

    // nothing more once it is closed
    send(&w, &windows, &rules, &mut seq, 0.0).await;
    trace(&w, &rule, "after", &mut out).await;

    let actual = out.join("\n");
    println!("{actual}");
    // (a checkout with CRLF line endings must not change the comparison)
    assert_eq!(actual, GOLDEN.replace("\r\n", "\n").trim_end());
}

/// Recorded on the branch, replayed unchanged on the tip before VEZHA-133.
const GOLDEN: &str = include_str!("qa133_lifecycle.golden.txt");
