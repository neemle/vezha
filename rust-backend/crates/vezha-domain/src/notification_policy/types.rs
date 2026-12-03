//! The vocabulary of the notification policy engine: time, severity, who is notified, the events that go in and the
//! decisions that come out. Everything is plain data (`serde`) so a persistence adapter can store it as it is.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Seconds since the Unix epoch (UTC). The engine never reads a clock: every time is an argument.
pub type Secs = i64;

/// The value that stands for "never": a due time that saturated. It is not reported as a wake-up and never fires.
pub const NEVER: Secs = Secs::MAX;

/// The shortest repeat interval the engine uses, in seconds (a shorter configured value behaves as this one).
pub const MIN_REPEAT_SECS: i64 = 60;

/// How bad a breach is. The order is the order of badness (`Warning < Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Warning,
    Critical,
}

/// The roles of a cluster member, as the access rules name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    Owner,
    Admin,
    Manager,
    Viewer,
}

/// Whom a notice goes to. The engine never resolves a target: the dispatcher turns a role into the verified channels
/// of the members that hold it, and a selection into the channels the rule or group lists (as the evaluator does).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Target {
    Channel(Uuid),
    Role(Role),
    Selection(Uuid),
}

/// What an alert is kept per: one cluster, one server, one rule and one dimension (`compute_dim_hash` of the labels).
/// A group incident of the evaluator is keyed with the group id in `rule` and an empty `dim`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AlertKey {
    pub cluster: Uuid,
    pub server: Uuid,
    pub rule: Uuid,
    pub dim: String,
}

impl AlertKey {
    /// The text the state maps are keyed by (a JSON object key must be a string).
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.cluster, self.server, self.rule, self.dim
        )
    }
}

/// One observation that a condition is breached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub key: AlertKey,
    pub severity: Severity,
    pub labels: BTreeMap<String, String>,
    /// The flapping hook: an evaluator that detects flapping itself sets it, and no new notice goes out meanwhile.
    pub flapping: bool,
}

/// Who acknowledged an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckSource {
    User(Uuid),
    Channel(Uuid),
}

/// What the engine is told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    Breach(Alert),
    Clear(AlertKey),
    Ack { key: AlertKey, by: AckSource },
    Tick,
}

/// Which notice a send, a schedule or a suppression is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NoticeKind {
    Alert,
    Escalation,
    Repeat,
    Clear,
    Digest,
}

/// One notice to one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub kind: NoticeKind,
    pub keys: Vec<AlertKey>,
    pub severity: Severity,
    pub target: Target,
    pub route: Option<Uuid>,
    pub step: u32,
    pub opened_at: Secs,
}

/// What a schedule decision announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduledKind {
    Escalation(u32),
    Repeat(u32),
    Digest,
}

/// A notice the engine will send by itself at `at` (the caller wakes it with a tick).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scheduled {
    pub keys: Vec<AlertKey>,
    pub what: ScheduledKind,
    pub at: Secs,
}

/// Why a notice was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuppressReason {
    Silenced(Uuid),
    Flapping,
    NoRoute,
    NoClear,
    NeverNotified,
    AlreadyAcknowledged,
    NotActive,
    RouteRemoved,
    Unsupported,
    /// A clear that a silence held was dropped because the alert opened again before the silence ended.
    Superseded,
}

/// A notice that was due and was not sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppressed {
    pub keys: Vec<AlertKey>,
    pub kind: NoticeKind,
    pub reason: SuppressReason,
}

/// What happened to an alert, for the delivery log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Recorded {
    Opened(Severity),
    Escalated(Severity),
    Acknowledged(AckSource),
    Resolved,
}

/// One thing the caller has to do or to log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Send(Notice),
    Schedule(Scheduled),
    Suppress(Suppressed),
    Record { key: AlertKey, what: Recorded },
}

/// The answer of one evaluation: the decisions in order, and when the engine wants a tick next (`None`: nothing is
/// pending, so only the next event matters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub decisions: Vec<Decision>,
    pub next_wakeup: Option<Secs>,
}

impl Outcome {
    /// The notices of the decisions, in order.
    pub fn sends(&self) -> Vec<&Notice> {
        self.decisions
            .iter()
            .filter_map(|decision| match decision {
                Decision::Send(notice) => Some(notice),
                _ => None,
            })
            .collect()
    }

    /// The suppressions of the decisions, in order.
    pub fn suppressions(&self) -> Vec<&Suppressed> {
        self.decisions
            .iter()
            .filter_map(|decision| match decision {
                Decision::Suppress(suppressed) => Some(suppressed),
                _ => None,
            })
            .collect()
    }
}
