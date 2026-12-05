//! What one telemetry message establishes about the rules (VEZHA-34 D3a2): `judge_message` (the breaches and the
//! verdicts), the `Verdicts` that auto-resolve reads, the payload with its metric points (`TelemetryAccepted`, D5), and the two readers of the
//! `metadata_json` an incident was stored with (`incident_holds_cooldown`, `GroupIncidentRef`). Moved out of
//! `vezha-backend/src/alert_eval.rs` with the one edit the logging needs; see `rust-backend/TESTING.md`,
//! `## VEZHA-34 D3a2`.
use crate::alerting::{
    CooldownKey, EvaluatorRule, RuleTrigger, evaluate_threshold, keep_worst_breach,
};
use crate::alerting_filter::{compute_dim_hash, matches_dimension_filter};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// One metric of the telemetry payload (the NATS `vezha.telemetry.accepted` message). Moved with `judge_message`, the only
/// rule that reads it; `Deserialize` is the payload's own derive, it is not an API type.
#[derive(Deserialize, Clone)]
pub struct MetricPoint {
    pub metric_key: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    pub value: f64,
}

/// Telemetry payload published by Ingress after accepting agent data (the NATS `vezha.telemetry.accepted` message), with the
/// [`MetricPoint`]s it carries. Moved here in VEZHA-34 D5 (the D3a2 QA note Q7), next to the point and to `judge_message`, the
/// rule that reads it; the `Uuid` fields' `Deserialize` is the reason the domain manifest asks for the feature `serde` of
/// `uuid` (no random source: `scripts/ci/check-domain-deps.sh`). The derive is the wire: the same fields, order and attributes
/// as before the move (the differential of `alerting_telemetry_tests.rs` reads one corpus through the old definition and this).
#[derive(Deserialize, Clone)]
pub struct TelemetryAccepted {
    pub server_id: Uuid,
    #[serde(default)]
    pub cluster_id: Option<Uuid>,
    pub session_id: String,
    pub seq: u64,
    pub metrics: Vec<MetricPoint>,
}

/// What one message established about the conditions of the rules (VEZHA-133): the input of
/// auto-resolve. `triggers` only says which rules breached; a rule that is absent from it may be
/// clear or may simply not have been evaluated (the window of a new agent session reports no
/// average for its first two samples, `alert_window::ClusterWindows::push`), and auto-resolve must tell
/// the two apart.
///
/// A series (rule, dimension) is
///
/// * clear: evaluated on this message (the average exists and the rule's metric and dimension
///   filter matched) and under every enabled threshold;
/// * breaching: evaluated and at or past a threshold;
/// * indeterminate: everything else; it has no entry at all.
///
/// The maps are private to the crate since VEZHA-34 D5 (the D3a2 QA note Q5): [`Verdicts::record`] is the one writer, so the
/// two sets of a rule hold only what the judgement of the message recorded; other crates read them through
/// [`Verdicts::rules`], [`RuleVerdict::breaching`] and [`RuleVerdict::clear`].
#[derive(Default)]
pub struct Verdicts {
    pub(crate) rules: HashMap<Uuid, RuleVerdict>,
}

#[derive(Default)]
pub struct RuleVerdict {
    /// Dimension hashes evaluated and breaching.
    pub(crate) breaching: HashSet<String>,
    /// Dimension hashes evaluated and not breaching.
    pub(crate) clear: HashSet<String>,
}

impl RuleVerdict {
    /// Dimension hashes evaluated and breaching.
    pub fn breaching(&self) -> &HashSet<String> {
        &self.breaching
    }

    /// Dimension hashes evaluated and not breaching.
    pub fn clear(&self) -> &HashSet<String> {
        &self.clear
    }
}

impl Verdicts {
    /// What was recorded, by rule id (read-only).
    pub fn rules(&self) -> &HashMap<Uuid, RuleVerdict> {
        &self.rules
    }

    /// The rule's condition was evaluated for this dimension on this message.
    pub fn record(&mut self, rule_id: Uuid, dim_hash: &str, breached: bool) {
        let verdict = self.rules.entry(rule_id).or_default();
        let side = if breached {
            &mut verdict.breaching
        } else {
            &mut verdict.clear
        };
        side.insert(dim_hash.to_string());
    }

    /// This dimension of the rule was evaluated and does not breach.
    pub fn dimension_is_clear(&self, rule_id: Uuid, dim_hash: &str) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.clear.contains(dim_hash) && !v.breaching.contains(dim_hash))
    }

    /// The rule was evaluated on at least one dimension and none of them breaches.
    pub fn rule_is_clear(&self, rule_id: Uuid) -> bool {
        self.rules
            .get(&rule_id)
            .is_some_and(|v| v.breaching.is_empty() && !v.clear.is_empty())
    }

    /// The AND-group condition of a group incident is false on this message: at least one of its
    /// `rules` (still members of the group) was evaluated and does not breach. A group whose rules
    /// all breach is still triggering; one with a rule this message could not evaluate and no
    /// rule found clear is indeterminate: either way it stays open (VEZHA-111, as VEZHA-133 for a
    /// rule). An empty `rules` is decided by the caller (`group_condition_is_clear`).
    pub fn group_is_clear(&self, rules: &[Uuid]) -> bool {
        rules.iter().any(|rule_id| self.rule_is_clear(*rule_id))
    }

    /// May the incident described by `metadata_json` (of the rule `rule_id`, when the rule still
    /// exists) be auto-resolved on this message?
    ///
    /// * a rule incident: when its dimension (the `dim_hash` of its metadata) is clear; an
    ///   incident from before VEZHA-110 has no dimension and needs the whole rule clear;
    /// * an incident with no rule to evaluate (a deleted rule, VEZHA-113; no readable metadata;
    ///   a group incident stored before VEZHA-111, which carries no rule id): there is no
    ///   condition to be indeterminate about, so it is resolved once it is past
    ///   `ORPHAN_GRACE_SECS`. (A group incident of VEZHA-111 or later is decided by
    ///   `group_is_clear` instead, in `resolve_stale_incidents`.)
    pub fn may_resolve(&self, rule_id: Option<Uuid>, metadata_json: Option<&str>) -> bool {
        let Some(rule_id) = rule_id else {
            return true;
        };
        let dim_hash = metadata_json
            .and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
            .and_then(|m| {
                m.get("dim_hash")
                    .and_then(|d| d.as_str())
                    .map(str::to_owned)
            });
        match dim_hash {
            Some(dim_hash) => self.dimension_is_clear(rule_id, &dim_hash),
            None => self.rule_is_clear(rule_id),
        }
    }
}

/// What auto-resolve reads of the metadata of a group incident written by VEZHA-111 or later.
#[derive(Debug, PartialEq)]
pub struct GroupIncidentRef {
    pub group_id: Uuid,
    pub rule_ids: Vec<Uuid>,
    pub metric_keys: Vec<String>,
}

impl GroupIncidentRef {
    /// `None` for anything that is not a VEZHA-111 group incident: no metadata, metadata that is
    /// not JSON, a rule incident (it has a `rule_id`; whatever else it carries), an incident that
    /// stores the group id alone (stored before VEZHA-111: no backfill, it keeps the orphan
    /// grace), or a group id or rule id that is not a UUID.
    pub fn parse(metadata_json: Option<&str>) -> Option<Self> {
        let meta = serde_json::from_str::<serde_json::Value>(metadata_json?).ok()?;
        if meta.get("rule_id").is_some() {
            return None;
        }
        let group_id = meta.get("group_id")?.as_str()?.parse().ok()?;
        let rule_ids = meta
            .get("rule_ids")?
            .as_array()?
            .iter()
            .map(|v| v.as_str()?.parse().ok())
            .collect::<Option<Vec<Uuid>>>()?;
        if rule_ids.is_empty() {
            return None;
        }
        let metric_keys = meta
            .get("metric_keys")
            .and_then(|v| v.as_array())
            .map(|keys| {
                keys.iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            group_id,
            rule_ids,
            metric_keys,
        })
    }
}

/// Whether an existing incident, by its `metadata_json`, holds the cooldown of `key`.
///
/// NOT USED BY THE EVALUATOR since VEZHA-208 E-INC: an incident is found by its stored `alert_key` (one open incident
/// per key, `alerting_incident`), not by reading the metadata of every recent incident. It stays as the pinned reading
/// of the metadata the previous release wrote (the migration's `legacy_alert_key` is the same reading, extended with the
/// canonical form of the ids) and for its tests.
///
/// * a rule incident holds it for the same rule and the same dimension; an incident written
///   before VEZHA-110 has no `dim_hash` and holds it for every dimension of its rule (it was
///   per server before, so this never fires more than the old guard did);
/// * a group incident holds it for its group only;
/// * an incident with no metadata, or metadata that is not JSON, of another rule or another
///   group, holds nothing.
pub fn incident_holds_cooldown(metadata_json: Option<&str>, key: &CooldownKey<'_>) -> bool {
    let Some(meta) = metadata_json.and_then(|m| serde_json::from_str::<serde_json::Value>(m).ok())
    else {
        return false;
    };
    let text = |field: &str| meta.get(field).and_then(|v| v.as_str());
    match key {
        CooldownKey::Rule { rule_id, dim_hash } => {
            text("rule_id") == Some(rule_id.to_string().as_str())
                && text("dim_hash").is_none_or(|d| d == *dim_hash)
        }
        CooldownKey::Group { group_id } => text("group_id") == Some(group_id.to_string().as_str()),
    }
}

/// What one telemetry message establishes about the rules, given the windowed average of each
/// of its metrics: the breaches (`triggers`, the worst per rule) and the verdicts (breaching or
/// clear, for auto-resolve). `average` is the window: it stores the sample of the metric and
/// answers its average (`None` while warming up). Everything that follows (firing, cooldown, the
/// groups, auto-resolve) works from these two values only, so two windows that answer alike
/// decide alike (`alert_window/tests.rs` replays this function over both).
///
/// `average` is called ONLY for a metric that some rule of `rules` names (`metric_key`): a metric
/// no rule names is never judged, so its window would be computed and thrown away, and an agent
/// that sends thousands of such metrics or label sets must not be able to fill the memory cap of
/// the cluster (VEZHA-21 review, `alert_window`: "Which series get a window").
///
/// The two edits of the move (VEZHA-34 D3a2), both at the signature: `metrics` is `telemetry.metrics` (the payload
/// struct `TelemetryAccepted`, with its ids and session, stays in the evaluator; only `.metrics` was ever read), and
/// `on_malformed_filter` is the logging seam of `matches_dimension_filter`: it is called with the id of a rule whose
/// dimension filter does not parse, once per (metric, rule) evaluation that reaches the filter, exactly where the
/// evaluator used to call `note_malformed_filter`; it is not called for a metric no rule names, for a metric `average`
/// answers `None` for, for a rule of another metric, or for a filter that parses.
pub fn judge_message(
    rules: &[EvaluatorRule],
    metrics: &[MetricPoint],
    mut average: impl FnMut(&MetricPoint, &str) -> Option<f64>,
    mut on_malformed_filter: impl FnMut(Uuid),
) -> (HashMap<Uuid, RuleTrigger>, Verdicts) {
    let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
    let mut verdicts = Verdicts::default();
    // the metric keys some rule names, built once per message: a message carries tens of metrics
    // and a cluster tens of rules, so asking `rules.iter().any(..)` per metric is a scan each
    let referenced: HashSet<&str> = rules.iter().map(|r| r.metric_key.as_str()).collect();

    for metric in metrics {
        if !referenced.contains(metric.metric_key.as_str()) {
            continue;
        }
        let dim_hash = compute_dim_hash(&metric.labels);
        let Some(avg) = average(metric, &dim_hash) else {
            continue;
        };

        for rule in rules {
            if rule.metric_key != metric.metric_key {
                continue;
            }
            if !matches_dimension_filter(
                rule.id,
                rule.dimension_filter_json.as_deref(),
                &metric.labels,
                &mut on_malformed_filter,
            ) {
                continue;
            }
            let breach = evaluate_threshold(rule, avg);
            verdicts.record(rule.id, &dim_hash, breach.is_some());
            if let Some(severity) = breach {
                keep_worst_breach(
                    &mut triggers,
                    RuleTrigger {
                        rule: rule.clone(),
                        severity,
                        avg_value: avg,
                        dim_hash: dim_hash.clone(),
                    },
                );
            }
        }
    }
    (triggers, verdicts)
}
