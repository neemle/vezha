//! The `legacy_cooldown` policy: what the alert evaluator (`alert_eval.rs`, VEZHA-110, 113, 133) does today, pinned.
//!
//! Today an incident is opened for an alert key unless an incident of that key started less than the window ago
//! (`started_at > NOW() - window`, whatever became of it), where the window is `effective_cooldown_secs` (the
//! cooldown, at least 60 s). A breach that goes on past the window opens a NEW incident and notifies again; there is no
//! escalation, no acknowledgement and no silence. A clear closes every open incident of the key that is strictly older
//! than the window (`age > window`), one notice each, and leaves the younger ones open for a later clear. A change of
//! severity inside the window changes nothing. Neither a duplicate breach nor an early clear is a decision.
//!
//! SINCE VEZHA-208 E-INC the evaluator no longer behaves like this model: one incident is open per alert key
//! (`incidents.alert_key`, `alerting_incident::AlertCondition`, which names the same key as [`AlertKey`]), a breach that
//! goes on past the window does not open a NEW incident but notifies the SAME one again (a `Repeat` notice of the same
//! episode, whose `step` is the repeat count so that no two share an identity), it stays open until a clear, and an
//! agent that is offline has its own alert key. This model, its row-model proofs (`qa_legacy_tests`) and the stored form
//! of its state are the evaluator BEFORE that change and are left as they are: nothing feeds the engine yet, and the
//! cut-over of the evaluator onto it (VEZHA-37) must bring this policy to the new rule, and its proofs with it, before
//! it can be called equivalent. The keys and the identity of a re-notification are pinned today
//! (`alerting_incident_policy_tests`).
//!
//! Not modelled: the 300 s orphan grace of an incident that has no rule to ask, and the stored incidents that carry no
//! dimension hash (they predate VEZHA-110); both are the evaluator's reading of rows, not a policy.
use super::types::{
    AlertKey, Decision, Event, Notice, NoticeKind, Secs, Severity, SuppressReason, Suppressed,
    Target,
};
use crate::alert_rule::ALERT_COOLDOWN_MAX_SECONDS;
use crate::alerting::effective_cooldown_secs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The settings of the legacy policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyCooldown {
    pub cooldown_secs: i32,
    pub target: Target,
    /// Whether closing an incident notifies. Today a RULE incident does and a GROUP incident does not (the resolve
    /// path asks the rule row, and a group incident has none), so the group policy sets this to false.
    pub notify_resolved: bool,
}

/// One incident of an alert key, as far as the cooldown needs to know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyIncident {
    pub started_at: Secs,
    pub severity: Severity,
    pub ended: bool,
}

impl LegacyCooldown {
    /// The window of the cooldown and of auto-resolve, in seconds.
    pub fn window_secs(&self) -> i64 {
        i64::from(effective_cooldown_secs(self.cooldown_secs))
    }

    fn notice(&self, kind: NoticeKind, key: &AlertKey, incident: &LegacyIncident) -> Decision {
        Decision::Send(Notice {
            kind,
            keys: vec![key.clone()],
            severity: incident.severity,
            target: self.target.clone(),
            route: None,
            step: 0,
            opened_at: incident.started_at,
        })
    }
}

type Incidents = BTreeMap<String, Vec<LegacyIncident>>;

/// Applies one event to the incidents of the legacy policy.
pub(super) fn apply(
    incidents: &mut Incidents,
    cfg: &LegacyCooldown,
    event: &Event,
    now: Secs,
) -> Vec<Decision> {
    match event {
        Event::Breach(alert) => breach(incidents, cfg, &alert.key, alert.severity, now),
        Event::Clear(key) => clear(incidents, cfg, key, now),
        Event::Ack { key, .. } => vec![unsupported(key)],
        Event::Tick => {
            prune(incidents, cfg, now);
            Vec::new()
        }
    }
}

fn is_kept(incident: &LegacyIncident, cfg: &LegacyCooldown, now: Secs) -> bool {
    let retention = cfg.window_secs().max(i64::from(ALERT_COOLDOWN_MAX_SECONDS));
    !incident.ended || now.saturating_sub(incident.started_at) <= retention
}

fn prune(incidents: &mut Incidents, cfg: &LegacyCooldown, now: Secs) {
    for list in incidents.values_mut() {
        list.retain(|incident| is_kept(incident, cfg, now));
    }
    incidents.retain(|_, list| !list.is_empty());
}

fn unsupported(key: &AlertKey) -> Decision {
    Decision::Suppress(Suppressed {
        keys: vec![key.clone()],
        kind: NoticeKind::Alert,
        reason: SuppressReason::Unsupported,
    })
}

fn holds_cooldown(incident: &LegacyIncident, window: i64, now: Secs) -> bool {
    now.saturating_sub(incident.started_at) < window
}

fn breach(
    incidents: &mut Incidents,
    cfg: &LegacyCooldown,
    key: &AlertKey,
    severity: Severity,
    now: Secs,
) -> Vec<Decision> {
    let window = cfg.window_secs();
    let list = incidents.entry(key.dedupe_key()).or_default();
    list.retain(|incident| is_kept(incident, cfg, now));
    if list
        .iter()
        .any(|incident| holds_cooldown(incident, window, now))
    {
        return Vec::new();
    }
    let incident = LegacyIncident {
        started_at: now,
        severity,
        ended: false,
    };
    list.push(incident);
    vec![cfg.notice(NoticeKind::Alert, key, &incident)]
}

fn clear(
    incidents: &mut Incidents,
    cfg: &LegacyCooldown,
    key: &AlertKey,
    now: Secs,
) -> Vec<Decision> {
    let window = cfg.window_secs();
    let Some(list) = incidents.get_mut(&key.dedupe_key()) else {
        return Vec::new();
    };
    let mut resolved: Vec<LegacyIncident> = Vec::new();
    for incident in list.iter_mut().filter(|incident| !incident.ended) {
        if now.saturating_sub(incident.started_at) > window {
            incident.ended = true;
            resolved.push(*incident);
        }
    }
    resolved.sort_by_key(|incident| incident.started_at);
    resolved
        .iter()
        .filter(|_| cfg.notify_resolved)
        .map(|incident| cfg.notice(NoticeKind::Clear, key, incident))
        .collect()
}
