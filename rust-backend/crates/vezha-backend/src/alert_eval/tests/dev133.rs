//! VEZHA-133: auto-resolve closes an incident only when this message POSITIVELY found its
//! condition clear. Before, `resolve_stale_incidents` asked only "did this message trigger the
//! rule", so a message that could not evaluate the rule at all (the window of a new agent session
//! reports no average for its first two samples, a message without the sample) closed every
//! incident older than the rule's cooldown, and the next warm message opened another one:
//! open/close flapping with a "Resolved" notification and a new alert each time.
//!
//! The scenario (also in `TESTING.md`, "Auto-resolve and indeterminate evaluations"), in
//! `an_agent_reconnect_does_not_close_an_incident_that_still_breaches`; the other tests pin what
//! is indeterminate, what stays as before, and the per-dimension resolution.
//!
//! A child module of the evaluator tests (shares `world()`, `labels`, `ClusterWindows`, `Verdicts`).

use super::*;

/// A metric of a message: key, labels, value.
pub(super) type Point<'a> = (&'a str, &'a [(&'a str, &'a str)], f64);

pub(super) const CPU: Point<'static> = ("cpu.total", &[], 99.0);
pub(super) const ROOT: &[(&str, &str)] = &[("mount", "/")];
pub(super) const DATA: &[(&str, &str)] = &[("mount", "/data")];

pub(super) fn dim_of(mount: &str) -> String {
    compute_dim_hash(&labels(&[("mount", mount)]))
}

/// One agent: a session and a sequence number, sending messages to `evaluate` with one in-memory
/// set of windows and one set of rules.
pub(super) struct Feed<'a> {
    w: &'a World,
    windows: ClusterWindows,
    rules: Vec<EvaluatorRule>,
    session: u32,
    seq: u64,
    /// The fixture server the messages come from (`server_id` unless `on` says otherwise).
    server: &'static str,
}

impl<'a> Feed<'a> {
    pub(super) async fn start(w: &'a World, rules: Vec<EvaluatorRule>) -> Feed<'a> {
        let windows = ClusterWindows::new();
        Feed {
            w,
            windows,
            rules,
            session: 1,
            seq: 0,
            server: "server_id",
        }
    }

    /// The messages come from another server of the fixture (QA of VEZHA-133).
    pub(super) fn on(mut self, server: &'static str) -> Self {
        self.server = server;
        self
    }

    /// The agent reconnects: a new session, the sequence starts over.
    pub(super) fn reconnect(&mut self) {
        self.session += 1;
        self.seq = 0;
    }

    /// `lost` messages never arrive: the next one has a gap in the sequence.
    pub(super) fn lose(&mut self, lost: u64) {
        self.seq += lost;
    }

    pub(super) async fn send(&mut self, points: &[Point<'_>]) {
        self.seq += 1;
        let mut telemetry = self.w.telemetry(self.server, self.seq, points);
        telemetry.session_id = format!("session-{}", self.session);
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

    pub(super) async fn send_n(&mut self, n: usize, points: &[Point<'_>]) {
        for _ in 0..n {
            self.send(points).await;
        }
    }
}

pub(super) async fn open(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NULL")
        .await
}

pub(super) async fn closed(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incidents WHERE ended_at IS NOT NULL")
        .await
}

pub(super) async fn auto_resolved_events(w: &World) -> i64 {
    w.count("SELECT count(*) FROM incident_events WHERE event_type = 'AutoResolved'")
        .await
}

/// "Resolved" notification requests (one per verified channel of the recipient).
pub(super) async fn resolved_notices(w: &World) -> usize {
    w.published("vezha.notification.request")
        .await
        .iter()
        .filter(|p| {
            p.json()["subject"]
                .as_str()
                .is_some_and(|s| s.starts_with("Resolved"))
        })
        .count()
}

/// Everything that tells a human an incident was resolved: the closed rows, the events, the NATS
/// message and the notifications. All four must stay at zero while nothing recovered.
pub(super) async fn nothing_was_resolved(w: &World, when: &str) {
    assert_eq!(closed(w).await, 0, "{when}: no incident is closed");
    assert_eq!(
        auto_resolved_events(w).await,
        0,
        "{when}: no AutoResolved event"
    );
    assert!(
        w.published("vezha.incident.resolved").await.is_empty(),
        "{when}: no vezha.incident.resolved"
    );
    assert_eq!(
        resolved_notices(w).await,
        0,
        "{when}: no Resolved notification"
    );
}

/// Makes every open incident older than any cooldown of these tests (300 s).
pub(super) async fn age(w: &World) {
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '400 seconds', last_notified_at = NOW() - interval '400 seconds' WHERE ended_at IS NULL",
            &[],
        )
        .await
        .unwrap();
}

/// The `dim_hash` of every closed incident, sorted.
pub(super) async fn closed_dims(w: &World) -> Vec<String> {
    let mut dims: Vec<String> = w
        .biz
        .query(
            "SELECT metadata_json::JSONB ->> 'dim_hash' AS dim FROM incidents WHERE ended_at IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("dim"))
        .collect();
    dims.sort();
    dims
}

/// An open incident of `rule` for `dim`, as `fire_incident` stores it, `age_secs` old.
pub(super) async fn stored(w: &World, rule: &EvaluatorRule, dim: &str, age_secs: f64) {
    let metadata = serde_json::json!({
        "rule_id": rule.id.to_string(),
        "metric_key": rule.metric_key,
        "avg_value": 99.0,
        "threshold": rule.warn_threshold,
        "dim_hash": dim,
    })
    .to_string();
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - make_interval(secs => $4), $5)",
            &[
                &Uuid::new_v4(),
                &w.id("cluster_id"),
                &w.id("server_id"),
                &age_secs,
                &metadata,
            ],
        )
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// The reproduction
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_reconnect_does_not_close_an_incident_that_still_breaches() {
    // THE SCENARIO (TESTING.md): a rule whose metric keeps breaching has an open incident older
    // than its cooldown; the agent reconnects (a new session); the window of the new session
    // reports no average for its first two samples, so nothing triggers although the metric is
    // still at 99. Red before VEZHA-133: the incident was closed on the first message of the new
    // session (AutoResolved, vezha.incident.resolved, a "Resolved" notice to every channel) and
    // another one opened on the third, when the window was warm.
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[CPU]).await;
    assert_eq!(open(&w).await, 1, "the incident of the breaching rule");
    age(&w).await;

    agent.reconnect();
    agent.send(&[CPU]).await;
    nothing_was_resolved(&w, "message 1 of the new session").await;
    agent.send(&[CPU]).await;
    nothing_was_resolved(&w, "message 2 of the new session").await;
    // message 3: the window is warm and breaches. The old incident is still open and older than
    // the cooldown, so (as in the steady state without a reconnect) it notifies again; nothing is
    // closed and nobody is told the metric recovered. (Before VEZHA-208 E-INC "another one opens":
    // two open incidents; now the one open incident is the incident, and it was told again.)
    agent.send(&[CPU]).await;
    nothing_was_resolved(&w, "message 3 of the new session").await;
    assert_eq!(open(&w).await, 1);
    assert_eq!(
        w.count("SELECT repeat_count::BIGINT FROM incidents").await,
        1,
        "it notified again"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_while_the_metric_has_really_recovered_still_waits_for_the_window() {
    // the metric is back to normal at the moment of the reconnect (5): the first two messages of
    // the new session still decide nothing; the third, when the window reports 5, closes it
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[CPU]).await;
    age(&w).await;
    agent.reconnect();
    let low: Point = ("cpu.total", &[], 5.0);
    agent.send(&[low]).await;
    nothing_was_resolved(&w, "1 sample").await;
    agent.send(&[low]).await;
    nothing_was_resolved(&w, "2 samples").await;
    agent.send(&[low]).await;
    assert_eq!(closed(&w).await, 1, "3 samples: evaluated and clear");
    assert_eq!(auto_resolved_events(&w).await, 1);
    assert_eq!(open(&w).await, 0);
}

// ---------------------------------------------------------------------------
// What is indeterminate
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_window_that_reports_nothing_keeps_the_incident_open_after_one_and_after_two_samples() {
    // `update_window_and_get_avg` reports None while the window holds fewer than three samples:
    // after a new session (reconnect) and after a gap in the sequence (messages lost). Each case
    // with the metric still breaching and with the metric recovered.
    for (what, reconnect) in [("new session", true), ("gap in the sequence", false)] {
        for (value, recovered) in [(99.0, false), (5.0, true)] {
            let w = world().await;
            w.channels().await;
            let rule = w
                .rule("cpu.total", "Above", Some(80), None, 300, None)
                .await;
            let mut agent = Feed::start(&w, vec![rule]).await;
            agent.send_n(3, &[CPU]).await;
            age(&w).await;
            if reconnect {
                agent.reconnect();
            } else {
                agent.lose(3);
            }
            let point: Point = ("cpu.total", &[], value);
            for samples in 1..=2 {
                agent.send(&[point]).await;
                nothing_was_resolved(&w, &format!("{what}, value {value}, {samples} sample(s)"))
                    .await;
            }
            agent.send(&[point]).await;
            // the third sample gives an average: a recovered metric closes the incident, a
            // breaching one does not
            assert_eq!(
                closed(&w).await,
                i64::from(recovered),
                "{what}, value {value}, 3 samples"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_message_without_a_sample_of_the_metric_keeps_the_incident_open() {
    // the window is warm and the metric was recovered, but this message carries no cpu.total at
    // all (a sample dropped by ingest screening, a collector that failed): nothing was
    // evaluated, so nothing recovered
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[CPU]).await;
    age(&w).await;
    let other: Point = ("mem.used_pct", &[], 10.0);
    agent.send_n(3, &[other]).await;
    nothing_was_resolved(&w, "three messages without cpu.total").await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_clear_rule_of_another_metric_resolves_nothing_of_this_one() {
    // a rule of another metric evaluated and clear does not resolve the incident of this one
    let w = world().await;
    let cpu_rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mem_rule = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![cpu_rule, mem_rule]).await;
    agent.send_n(3, &[CPU]).await;
    age(&w).await;
    let mem: Point = ("mem.used_pct", &[], 10.0);
    agent.send_n(3, &[mem]).await;
    assert_eq!(
        closed(&w).await,
        0,
        "the memory rule was clear, the cpu rule was not evaluated"
    );
}

// ---------------------------------------------------------------------------
// Normal recovery is as before
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_recovered_metric_closes_the_incident_after_its_cooldown_with_the_same_messages() {
    let w = world().await;
    w.channels().await;
    let rule = w
        .rule("cpu.total", "Above", Some(80), None, 300, None)
        .await;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(3, &[CPU]).await;
    let incident: Uuid = w
        .biz
        .query_one("SELECT id FROM incidents", &[])
        .await
        .unwrap()
        .get("id");

    // clear, but the incident is only 100 s old: the cooldown delay holds it open
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '100 seconds', last_notified_at = NOW() - interval '100 seconds'",
            &[],
        )
        .await
        .unwrap();
    let low: Point = ("cpu.total", &[], 0.0);
    agent.send(&[low]).await;
    assert_eq!(
        closed(&w).await,
        0,
        "inside the cooldown: (99*3+0)/4 = 74.25 is clear but too young"
    );

    // past the cooldown: closed, with the event, the NATS message and the notices of before
    age(&w).await;
    agent.send(&[low]).await;
    assert_eq!(closed(&w).await, 1);
    let message: String = w
        .biz
        .query_one(
            "SELECT message FROM incident_events WHERE event_type = 'AutoResolved'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(message, "Metric returned to normal range");
    let resolved = w.published("vezha.incident.resolved").await;
    assert_eq!(resolved.len(), 1);
    assert_eq!(
        resolved[0].json(),
        serde_json::json!({
            "incident_id": incident,
            "cluster_id": w.id("cluster_id"),
            "server_id": w.id("server_id"),
        })
    );
    let notices: Vec<Published> = w
        .published("vezha.notification.request")
        .await
        .into_iter()
        .filter(|p| p.json()["subject"] == "Resolved: cpu.total")
        .collect();
    assert_eq!(notices.len(), 2, "the owner's two verified channels");
    assert!(notices.iter().all(|p| {
        let body = p.json()["body"].as_str().unwrap().to_string();
        body.contains("cpu.total returned to normal range")
            && body.contains(&format!("Incident ID: {incident}"))
    }));
}

// ---------------------------------------------------------------------------
// Per dimension
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_clear_label_set_is_resolved_while_another_label_set_of_the_rule_still_breaches() {
    // VEZHA-110 keeps one incident per rule AND label set: `/` breaches, `/data` is clear. Only
    // the incident of `/data` closes; the breach of `/` does not keep it open (before, any
    // breaching label set of the rule kept every incident of the rule open).
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    stored(&w, &rule, &dim_of("/data"), 400.0).await;
    let root = ROOT;
    let data = DATA;
    let both: [Point; 2] = [("disk.used_pct", root, 99.0), ("disk.used_pct", data, 50.0)];
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent.send_n(2, &both).await;
    assert_eq!(closed(&w).await, 0, "two samples: no average yet");
    agent.send(&both).await;
    assert_eq!(closed_dims(&w).await, vec![dim_of("/data")]);
    assert_eq!(auto_resolved_events(&w).await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_label_set_missing_from_the_message_stays_open_beside_one_that_is_clear() {
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    stored(&w, &rule, &dim_of("/data"), 400.0).await;
    let root = ROOT;
    let data = DATA;
    let mut agent = Feed::start(&w, vec![rule]).await;
    // `/data` is reported twice, then drops out (a mount that went away): it has no average
    agent
        .send_n(
            2,
            &[("disk.used_pct", root, 50.0), ("disk.used_pct", data, 50.0)],
        )
        .await;
    agent.send(&[("disk.used_pct", root, 50.0)]).await;
    assert_eq!(
        closed_dims(&w).await,
        vec![dim_of("/")],
        "`/` is evaluated and clear, `/data` was not evaluated"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_label_set_clear_closes_every_incident_of_the_rule() {
    let w = world().await;
    let rule = w
        .rule("disk.used_pct", "Above", Some(80), None, 300, None)
        .await;
    stored(&w, &rule, &dim_of("/"), 400.0).await;
    stored(&w, &rule, &dim_of("/data"), 400.0).await;
    let root = ROOT;
    let data = DATA;
    let mut agent = Feed::start(&w, vec![rule]).await;
    agent
        .send_n(
            3,
            &[("disk.used_pct", root, 50.0), ("disk.used_pct", data, 50.0)],
        )
        .await;
    assert_eq!(closed(&w).await, 2);
}

// ---------------------------------------------------------------------------
// Incidents with no rule to evaluate are closed as before
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_group_incident_waits_for_a_message_that_evaluates_its_group_and_a_deleted_rules_is_closed_as_before()
 {
    // RE-RECORDED by VEZHA-111 (it was `group_incidents_and_incidents_of_a_deleted_rule_are_closed_as_before`:
    // a group incident carried no rule id, so its auto-resolve ignored the verdicts and closed it
    // 300 s after it started on whatever message arrived, the first message of a new session
    // included, although the group still breached). Now the group incident is decided by its
    // group's condition (`group_condition_is_clear`): the first message of a new session
    // evaluates nothing, so the group incident stays open. The incident of a deleted rule has no
    // rule (VEZHA-113) and still ignores the verdicts: it is closed on whatever message arrives.
    let w = world().await;
    let cluster = w.id("cluster_id");
    let group = Uuid::new_v4();
    w.biz
        .execute(
            "INSERT INTO alert_rule_groups (id, user_id, cluster_id, name, cooldown_seconds)
             VALUES ($1, $2, $3, 'g', 300)",
            &[&group, &w.id("owner_user_id"), &cluster],
        )
        .await
        .unwrap();
    let cpu = w
        .rule("cpu.total", "Above", Some(80), None, 300, Some(group))
        .await;
    let mem = w
        .rule("mem.used_pct", "Above", Some(80), None, 300, Some(group))
        .await;
    let both: [Point; 2] = [CPU, ("mem.used_pct", &[], 99.0)];
    let mut agent = Feed::start(&w, vec![cpu, mem]).await;
    agent.send_n(3, &both).await;
    assert_eq!(open(&w).await, 1, "the group incident");
    // an incident of a rule that no longer exists
    w.biz
        .execute(
            "INSERT INTO incidents (id, cluster_id, server_id, title, type, severity, is_global,
                                    started_at, metadata_json)
             VALUES ($1, $2, $3, 't', 'MetricAlert', 'Warning', false,
                     NOW() - interval '3600 seconds', $4)",
            &[
                &Uuid::new_v4(),
                &cluster,
                &w.id("server_id"),
                &format!(r#"{{"rule_id":"{}","dim_hash":"default"}}"#, Uuid::new_v4()),
            ],
        )
        .await
        .unwrap();
    age(&w).await;
    w.biz
        .execute(
            "UPDATE incidents SET started_at = NOW() - interval '3600 seconds', last_notified_at = NOW() - interval '3600 seconds'
             WHERE metadata_json LIKE '%dim_hash%'",
            &[],
        )
        .await
        .unwrap();

    agent.reconnect();
    agent.send(&both).await;
    assert_eq!(
        closed(&w).await,
        1,
        "only the deleted rule's, as before; the group incident (400 s old, past its 300 s group window) stays open on a \
         message that evaluated nothing"
    );
    assert_eq!(open(&w).await, 1, "the group incident");
}

// ---------------------------------------------------------------------------
// The verdicts themselves (no database)
// ---------------------------------------------------------------------------

fn id() -> Uuid {
    Uuid::new_v4()
}

fn dims(entries: &[(Uuid, &str, bool)]) -> Verdicts {
    let mut verdicts = Verdicts::default();
    for (rule, dim, breached) in entries {
        verdicts.record(*rule, dim, *breached);
    }
    verdicts
}

fn meta(dim: Option<&str>) -> Option<String> {
    Some(match dim {
        Some(d) => format!(r#"{{"rule_id":"x","dim_hash":"{d}"}}"#),
        None => r#"{"rule_id":"x"}"#.to_string(),
    })
}

#[test]
fn a_dimension_is_resolved_only_when_it_was_evaluated_and_is_clear() {
    let (r, other) = (id(), id());
    let verdicts = dims(&[
        (r, "clear", false),
        (r, "breach", true),
        (other, "clear", false),
    ]);
    let may = |rule: Uuid, dim: &str| verdicts.may_resolve(Some(rule), meta(Some(dim)).as_deref());
    assert!(may(r, "clear"), "evaluated and clear");
    assert!(!may(r, "breach"), "breaching");
    assert!(
        !may(r, "never-evaluated"),
        "indeterminate: no entry for the dimension (another dimension of the rule being clear or breaching changes nothing)"
    );
    assert!(
        !may(other, "breach"),
        "another rule's dimension is no verdict of this one"
    );
    assert!(!may(id(), "clear"), "a rule that was not evaluated at all");
}

#[test]
fn a_dimension_both_clear_and_breaching_in_one_message_is_not_resolved() {
    // the same label set twice in one message with different samples: the safe reading is that it
    // breaches
    let r = id();
    let verdicts = dims(&[(r, "d", false), (r, "d", true)]);
    assert!(!verdicts.may_resolve(Some(r), meta(Some("d")).as_deref()));
}

#[test]
fn an_incident_without_a_dimension_needs_the_whole_rule_clear() {
    // written before VEZHA-110: no `dim_hash`
    let (r, b, none) = (id(), id(), id());
    let verdicts = dims(&[
        (r, "a", false),
        (r, "b", false),
        (b, "a", false),
        (b, "b", true),
    ]);
    assert!(
        verdicts.may_resolve(Some(r), meta(None).as_deref()),
        "every evaluated label set is clear"
    );
    assert!(
        !verdicts.may_resolve(Some(b), meta(None).as_deref()),
        "one label set still breaches"
    );
    assert!(
        !verdicts.may_resolve(Some(none), meta(None).as_deref()),
        "nothing evaluated"
    );
}

#[test]
fn an_incident_with_no_rule_is_resolved_whatever_the_verdicts_say() {
    // a deleted rule (VEZHA-113), a group incident (VEZHA-111), metadata that is not JSON: no rule
    // is joined, nothing to be indeterminate about
    let verdicts = Verdicts::default();
    assert!(verdicts.may_resolve(None, meta(Some("d")).as_deref()));
    assert!(verdicts.may_resolve(None, Some(r#"{"group_id":"g"}"#)));
    assert!(verdicts.may_resolve(None, Some("not json")));
    assert!(verdicts.may_resolve(None, None));
}

#[test]
fn unreadable_metadata_of_an_existing_rule_is_treated_as_an_incident_without_a_dimension() {
    let r = id();
    let verdicts = dims(&[(r, "a", false)]);
    assert!(verdicts.may_resolve(Some(r), Some("not json")));
    assert!(!verdicts.may_resolve(Some(id()), Some("not json")));
}
