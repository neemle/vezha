//! VEZHA-33 T-ALERT QA: the differential transcript. One scenario set (thresholds, the window,
//! the cooldown, a group incident, auto-resolve, an orphan, five channels of which two cannot be
//! delivered) is run through `evaluate`, and every step dumps the incident rows, the events and the
//! NATS messages IN THE ORDER THEY WERE PUBLISHED (the golden of `qa133_lifecycle` sorts its lines,
//! so it does not pin the order), ids replaced by their order of first appearance.
//!
//! The file uses only `world()`, `evaluate` (through `run_eval`, the one line that differs between
//! the trees: the pools of the branch, the clients before it) and the test world's helpers, so the
//! SAME file runs on `57785f71` and on the tip, and the two transcripts are compared with `diff`.
//! With `QA_TRANSCRIPT_OUT=<path>` the transcript is written there; without it the test only runs.

use super::*;

async fn run_eval(
    w: &World,
    windows: &ClusterWindows,
    rules: &[EvaluatorRule],
    t: &TelemetryAccepted,
) {
    evaluate(&w.biz_pool, &w.met_pool, windows, &w.bus, t, rules)
        .await
        .unwrap();
}

fn normalise(text: &str, seen: &mut Vec<String>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let is_uuid = i + 36 <= bytes.len()
            && text.is_char_boundary(i)
            && text.is_char_boundary(i + 36)
            && Uuid::parse_str(&text[i..i + 36]).is_ok()
            && bytes[i + 8] == b'-'
            && bytes[i + 13] == b'-';
        if is_uuid {
            let id = text[i..i + 36].to_string();
            let n = match seen.iter().position(|s| *s == id) {
                Some(n) => n,
                None => {
                    seen.push(id);
                    seen.len() - 1
                }
            };
            out.push_str(&format!("<id{n}>"));
            i += 36;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

async fn dump(w: &World, label: &str, out: &mut String, seen: &mut Vec<String>) {
    let mut raw = format!("== {label}\n");
    for r in w
        .biz
        .query(
            "SELECT id, title, severity, is_global, ended_at IS NOT NULL AS ended, metadata_json \
             FROM incidents ORDER BY started_at, id",
            &[],
        )
        .await
        .unwrap()
    {
        raw.push_str(&format!(
            "incident {} {:?} {} global={} ended={} {}\n",
            r.get::<_, Uuid>("id"),
            r.get::<_, String>("title"),
            r.get::<_, String>("severity"),
            r.get::<_, bool>("is_global"),
            r.get::<_, bool>("ended"),
            r.get::<_, Option<String>>("metadata_json")
                .unwrap_or_default()
        ));
    }
    for r in w
        .biz
        .query(
            "SELECT incident_id, event_type, message FROM incident_events \
             ORDER BY event_type, message, incident_id",
            &[],
        )
        .await
        .unwrap()
    {
        raw.push_str(&format!(
            "event {} {} {:?}\n",
            r.get::<_, Uuid>("incident_id"),
            r.get::<_, String>("event_type"),
            r.get::<_, String>("message")
        ));
    }
    let snapshots = w
        .count("SELECT count(*) FROM incident_metric_snapshots")
        .await;
    raw.push_str(&format!("snapshots {snapshots}\n"));
    for p in w.published("vezha.").await {
        raw.push_str(&format!("nats {} {}\n", p.subject, p.text()));
    }
    out.push_str(&normalise(&raw, seen));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_differential_transcript_of_the_scenario_set() {
    let w = world().await;
    w.channels().await;
    // two more verified channels that cannot be delivered as they stand: an e-mail without an
    // address and a Telegram chat of the wrong type (the evaluator only requests, whatever the
    // dispatcher later makes of them; the transcript records what it requested, and in which order)
    w.biz
        .execute(
            "INSERT INTO notification_channels (id, user_id, type, config_json, verified) VALUES \
               ('00000000-0000-0000-0000-0000000000a1', $1, 'Email', 'not json', true), \
               ('00000000-0000-0000-0000-0000000000a2', $1, 'Telegram', '{\"chat_id\":\"x\"}', true)",
            &[&w.id("owner_user_id")],
        )
        .await
        .unwrap();
    // a standalone rule with two levels, a second one with a cooldown under the floor, and a group
    let cpu = w
        .rule("cpu.total", "Above", Some(80), Some(95), 300, None)
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(70), None, 5, None)
        .await;
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds) \
             VALUES ($1, $2, $3, 'disk and load', 600)",
            &[&group, &w.id("owner_user_id"), &w.id("cluster_id")],
        )
        .await
        .unwrap();
    let disk = w
        .rule("disk.used_pct", "Above", Some(50), None, 300, Some(group))
        .await;
    let load = w
        .rule("load.1m", "Above", Some(2), None, 300, Some(group))
        .await;
    let rules = vec![cpu.clone(), mem.clone(), disk.clone(), load.clone()];
    let windows = ClusterWindows::new();
    let mut seq = 0_u64;
    let mut out = String::new();
    let mut seen: Vec<String> = Vec::new();

    let message = |seq: &mut u64, cpu: f64, mem: f64, disk: f64, load: f64| {
        *seq += 1;
        w.telemetry(
            "server_id",
            *seq,
            &[
                ("cpu.total", &[], cpu),
                ("mem.used_pct", &[], mem),
                ("disk.used_pct", &[], disk),
                ("load.1m", &[], load),
            ],
        )
    };

    // quiet, then the window fills with a breach of the warning level of cpu and mem, the group
    // needs both of its rules
    for _ in 0..2 {
        let t = message(&mut seq, 10.0, 10.0, 10.0, 0.5);
        run_eval(&w, &windows, &rules, &t).await;
    }
    dump(&w, "quiet", &mut out, &mut seen).await;
    for _ in 0..3 {
        let t = message(&mut seq, 90.0, 90.0, 10.0, 0.5);
        run_eval(&w, &windows, &rules, &t).await;
    }
    dump(&w, "cpu and mem breach", &mut out, &mut seen).await;
    // cpu goes critical inside the cooldown: no second incident; the group's rules both breach
    for _ in 0..4 {
        let t = message(&mut seq, 99.0, 90.0, 90.0, 9.0);
        run_eval(&w, &windows, &rules, &t).await;
    }
    dump(&w, "critical and group", &mut out, &mut seen).await;
    // everything recovers inside the cooldowns of the incidents
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '100 seconds', last_notified_at = NOW() - interval '100 seconds'",
            &[],
        )
        .await
        .unwrap();
    for _ in 0..12 {
        let t = message(&mut seq, 1.0, 1.0, 1.0, 0.1);
        run_eval(&w, &windows, &rules, &t).await;
    }
    dump(&w, "recovered inside cooldown", &mut out, &mut seen).await;
    // an orphan: an open incident of a rule that is gone, old enough for the grace
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global, \
                started_at, metadata_json) VALUES \
             ('00000000-0000-0000-0000-0000000000b1', $1, $2, 'orphan', 'MetricAlert', 'Warning', \
              false, NOW() - interval '1000 seconds', \
              '{\"rule_id\":\"00000000-0000-0000-0000-0000000000c1\",\"metric_key\":\"cpu.total\"}')",
            &[&w.id("cluster_id"), &w.id("server_id")],
        )
        .await
        .unwrap();
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '400 seconds', last_notified_at = NOW() - interval '400 seconds' WHERE title <> 'orphan'",
            &[],
        )
        .await
        .unwrap();
    let t = message(&mut seq, 1.0, 1.0, 1.0, 0.1);
    run_eval(&w, &windows, &rules, &t).await;
    dump(&w, "resolved", &mut out, &mut seen).await;
    // a new breach after the resolve fires again (past every cooldown), then the same rules inside
    // their cooldown are silent
    for _ in 0..12 {
        let t = message(&mut seq, 97.0, 90.0, 90.0, 9.0);
        run_eval(&w, &windows, &rules, &t).await;
    }
    dump(&w, "fired again", &mut out, &mut seen).await;

    if let Ok(path) = std::env::var("QA_TRANSCRIPT_OUT") {
        std::fs::write(path, &out).expect("write the transcript");
    }
    assert!(out.contains("== fired again"));
}
