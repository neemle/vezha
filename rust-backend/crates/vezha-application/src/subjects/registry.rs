//! The registry of the NATS subjects of the Vezha backend (VEZHA-36 O1a): ONE place that spells the subject strings, a builder
//! per kind, the parse functions of the subscribe side and the seal policy of each kind.
//!
//! The strings are the wire between the backend nodes (the business node, the ingress node, the evaluator, the notification
//! worker) and stay BYTE-IDENTICAL to what the code spells today; `subjects_registry_tests` pins every builder against the
//! literal format of the backend source, and the backend has a test that counts those literals (`nats_wire_golden_tests`), so
//! a changed format is a red test. This file is the ONE file outside the adapters layer that may hold a `"vezha.` literal:
//! `ci/arch/architecture.toml` has a single `[[ignore]]` entry for the rule `infra-literal-nats` that names exactly this path
//! (the file is deliberately not named `mod.rs` or `lib.rs`: the checker refuses a waiver on those). Do not assemble a subject
//! from pieces elsewhere to dodge the rule: add a builder here.
//!
//! # The seal policy is part of the kind
//!
//! `nats_auth` (the `VZN1` envelope MAC) seals PER SUBJECT today, and an adapter must keep it that way (see the module doc of
//! [`crate::event_bus`]): the five SEALED kinds are `cmd`, `tunnel` (to the agent), `tunnel-out`, `tunnel-mode` and `config`;
//! the six UNSEALED ones are the telemetry, the rule change, the presence beat, the incident events and the notification
//! request. [`Subjects::seal_of`] decides for a received or a published subject:
//!
//! * a subject under one of the five sealed FAMILIES (`vezha.<family>.<anything>`) is sealed, whatever its shape: a message that
//!   arrives on `vezha.tunnel.<server>.<something unexpected>` is opened (and dropped when it does not open), as the
//!   subscription of the backend does today, never handed on raw;
//! * a REPLY subject (`_INBOX.<anything>`, what `Client::new_inbox` makes) is sealed: the answer to a command travels sealed for
//!   the inbox it is published to (`handle_nats_command_with`: `seal_with(auth, reply_to, ..)`, and `open(msg.subject, ..)`
//!   on the requester). The adapter opens every reply and seals every publish to an inbox, whatever the request subject was:
//!   there is no request on an unsealed subject today, and a responder cannot know whether the request was sealed;
//! * every other subject is plain: its payload is not touched.
//!
//! # What the builders refuse
//!
//! A piece that goes into ONE token (a session id, a frame kind) must be one token: not empty, no dot, no whitespace or control
//! character, no wildcard, at most [`ONE_TOKEN_MAX_CHARS`] (128) characters (F4 of the O1b QA). Today's `format!` accepts anything; the callers filter the odd ones before (`route_agent_tunnel_frame`
//! publishes nothing for "a session id with dots or wildcards in it"), and the registry makes that rule a type-level `Result`
//! instead of a malformed subject on the bus. A server id is a [`Uuid`] and prints hyphenated lowercase, as `{server_id}` does.

use uuid::Uuid;

use crate::subjects::{Subject, SubjectError, SubjectPattern};

/// Whether the payload of a subject travels inside the `VZN1` envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Seal {
    /// The payload is raw (JSON, a bare UUID text): the adapter does not touch it.
    Plain,
    /// The payload is sealed on publish and opened on receive (the envelope binds the subject, and the reply subject when
    /// there is one); a message that does not open is dropped.
    Sealed,
}

/// The kinds of subject the backend uses, one per builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubjectKind {
    /// `vezha.cmd.<server>`: the command relay to the node that holds the agent (a request; the reply is sealed for its inbox).
    Cmd,
    /// `vezha.tunnel.<server>.to-agent.<session>.<kind>`: start, stop and the browser frames of a tunnel session.
    TunnelToAgent,
    /// `vezha.tunnel-out.<session>.<kind>[.<server>]`: the agent's frames and the `closed` marker.
    TunnelOut,
    /// `vezha.tunnel-mode.<session>.<server>`: the one-byte input mode of a session.
    TunnelMode,
    /// `vezha.config.<server>`: the collector configuration push.
    Config,
    /// `vezha.telemetry.accepted`: the ingest tells the evaluator that telemetry was accepted.
    TelemetryAccepted,
    /// `vezha.alert_rules.changed`: the rule set of a cluster changed (the payload is the cluster id as text).
    AlertRulesChanged,
    /// `vezha.alert-evaluator.presence`: the presence beat of the evaluator nodes.
    Presence,
    /// `vezha.incident.started`.
    IncidentStarted,
    /// `vezha.incident.resolved`.
    IncidentResolved,
    /// `vezha.notification.request`: a notification for the worker.
    NotificationRequest,
}

impl SubjectKind {
    /// Every kind.
    pub const ALL: [SubjectKind; 11] = [
        SubjectKind::Cmd,
        SubjectKind::TunnelToAgent,
        SubjectKind::TunnelOut,
        SubjectKind::TunnelMode,
        SubjectKind::Config,
        SubjectKind::TelemetryAccepted,
        SubjectKind::AlertRulesChanged,
        SubjectKind::Presence,
        SubjectKind::IncidentStarted,
        SubjectKind::IncidentResolved,
        SubjectKind::NotificationRequest,
    ];

    /// The seal policy of the kind (the lists of the module doc).
    pub const fn seal(self) -> Seal {
        match self {
            SubjectKind::Cmd
            | SubjectKind::TunnelToAgent
            | SubjectKind::TunnelOut
            | SubjectKind::TunnelMode
            | SubjectKind::Config => Seal::Sealed,
            SubjectKind::TelemetryAccepted
            | SubjectKind::AlertRulesChanged
            | SubjectKind::Presence
            | SubjectKind::IncidentStarted
            | SubjectKind::IncidentResolved
            | SubjectKind::NotificationRequest => Seal::Plain,
        }
    }

    /// A stable lowercase name for logs and counters.
    pub const fn name(self) -> &'static str {
        match self {
            SubjectKind::Cmd => "cmd",
            SubjectKind::TunnelToAgent => "tunnel_to_agent",
            SubjectKind::TunnelOut => "tunnel_out",
            SubjectKind::TunnelMode => "tunnel_mode",
            SubjectKind::Config => "config",
            SubjectKind::TelemetryAccepted => "telemetry_accepted",
            SubjectKind::AlertRulesChanged => "alert_rules_changed",
            SubjectKind::Presence => "presence",
            SubjectKind::IncidentStarted => "incident_started",
            SubjectKind::IncidentResolved => "incident_resolved",
            SubjectKind::NotificationRequest => "notification_request",
        }
    }
}

/// The parts of a `vezha.tunnel.<server>.to-agent.<session>.<kind>` subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelToAgentSubject {
    /// The agent the frame is for.
    pub server: Uuid,
    /// The browser session.
    pub session: String,
    /// The frame kind (`start-terminal`, `stop-terminal`, `terminal-data`, `terminal-resize`, `vnc`, ...).
    pub kind: String,
}

/// The parts of a `vezha.tunnel-out.<session>.<kind>[.<owner>]` subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelOutSubject {
    /// The browser session.
    pub session: String,
    /// The frame kind.
    pub kind: String,
    /// What follows the kind, whatever it holds: the server id of the agent for a current publisher, nothing for the older
    /// `<session>.<kind>` subject (rolling upgrade). The consumer decides what an owner that is not a server id means
    /// (`AgentHub::admit_tunnel_out`).
    pub owner: Option<String>,
}

/// The families under `vezha.` whose payload is sealed (the five sealed kinds).
const SEALED_FAMILIES: [&str; 5] = ["cmd", "tunnel", "tunnel-out", "tunnel-mode", "config"];
/// The first token of a reply subject (`async_nats::Client::new_inbox`).
const INBOX_ROOT: &str = "_INBOX";

/// The namespace of the builders and parsers.
pub struct Subjects;

/// The most characters a piece that goes into ONE token (a session id, a frame kind) may have (F4 of the O1b QA). A NATS server closes the
/// connection of a client whose control line passes 4096 bytes (`-ERR 'Maximum Control Line Exceeded'`: the bus reconnects, every
/// subscription is re-established, and the publisher of a 5000 character piece has cost every other caller of the process a
/// reconnect); a real session id is a UUID (36) and the hub records a relayed session only up to 128 bytes, a frame kind is a word.
pub const ONE_TOKEN_MAX_CHARS: usize = 128;

fn one_token(text: &str) -> Result<&str, SubjectError> {
    if text.is_empty() {
        return Err(SubjectError::Empty);
    }
    if text.chars().count() > ONE_TOKEN_MAX_CHARS {
        return Err(SubjectError::TokenTooLong);
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SubjectError::Whitespace);
    }
    if text.contains('.') {
        return Err(SubjectError::NotOneToken);
    }
    if text.contains(['*', '>']) {
        return Err(SubjectError::WildcardInSubject);
    }
    Ok(text)
}

/// A server id in its one canonical spelling (hyphenated, lowercase): what `{server_id}` prints. `Uuid::parse_str` also takes
/// the simple, braced and urn forms and uppercase; the registry does not, so a subject names a server in one way only.
fn canonical_uuid(text: &str) -> Option<Uuid> {
    Uuid::parse_str(text)
        .ok()
        .filter(|id| id.hyphenated().to_string() == text)
}

fn tokens(subject: &Subject) -> Vec<&str> {
    subject.as_str().split('.').collect()
}

impl Subjects {
    /// `vezha.cmd.<server>`.
    pub fn cmd(server: Uuid) -> Subject {
        Subject::from_checked(format!("vezha.cmd.{server}"))
    }

    /// `vezha.tunnel.<server>.to-agent.<session>.<kind>`.
    pub fn tunnel_to_agent(
        server: Uuid,
        session: &str,
        kind: &str,
    ) -> Result<Subject, SubjectError> {
        let (session, kind) = (one_token(session)?, one_token(kind)?);
        Ok(Subject::from_checked(format!(
            "vezha.tunnel.{server}.to-agent.{session}.{kind}"
        )))
    }

    /// `vezha.tunnel.<server>.>`: everything for one agent (what the ingress node that holds it subscribes to).
    pub fn tunnel_to_agent_all(server: Uuid) -> SubjectPattern {
        SubjectPattern::from_checked(format!("vezha.tunnel.{server}.>"))
    }

    /// `vezha.tunnel-out.<session>.<kind>.<server>`.
    pub fn tunnel_out(session: &str, kind: &str, server: Uuid) -> Result<Subject, SubjectError> {
        let (session, kind) = (one_token(session)?, one_token(kind)?);
        Ok(Subject::from_checked(format!(
            "vezha.tunnel-out.{session}.{kind}.{server}"
        )))
    }

    /// `vezha.tunnel-out.<session>.>`: everything an agent sends for one session (what the browser node subscribes to; it also
    /// matches the older `<session>.<kind>` subject).
    pub fn tunnel_out_session(session: &str) -> Result<SubjectPattern, SubjectError> {
        let session = one_token(session)?;
        Ok(SubjectPattern::from_checked(format!(
            "vezha.tunnel-out.{session}.>"
        )))
    }

    /// `vezha.tunnel-mode.<session>.<server>`.
    pub fn tunnel_mode(session: &str, server: Uuid) -> Result<Subject, SubjectError> {
        let session = one_token(session)?;
        Ok(Subject::from_checked(format!(
            "vezha.tunnel-mode.{session}.{server}"
        )))
    }

    /// `vezha.tunnel-mode.<session>.>`.
    pub fn tunnel_mode_session(session: &str) -> Result<SubjectPattern, SubjectError> {
        let session = one_token(session)?;
        Ok(SubjectPattern::from_checked(format!(
            "vezha.tunnel-mode.{session}.>"
        )))
    }

    /// `vezha.config.<server>`.
    pub fn config(server: Uuid) -> Subject {
        Subject::from_checked(format!("vezha.config.{server}"))
    }

    /// `vezha.telemetry.accepted`.
    pub fn telemetry_accepted() -> Subject {
        Subject::from_checked("vezha.telemetry.accepted".to_string())
    }

    /// `vezha.alert_rules.changed`.
    pub fn alert_rules_changed() -> Subject {
        Subject::from_checked("vezha.alert_rules.changed".to_string())
    }

    /// `vezha.alert-evaluator.presence`.
    pub fn presence() -> Subject {
        Subject::from_checked("vezha.alert-evaluator.presence".to_string())
    }

    /// `vezha.incident.started`.
    pub fn incident_started() -> Subject {
        Subject::from_checked("vezha.incident.started".to_string())
    }

    /// `vezha.incident.resolved`.
    pub fn incident_resolved() -> Subject {
        Subject::from_checked("vezha.incident.resolved".to_string())
    }

    /// `vezha.notification.request`.
    pub fn notification_request() -> Subject {
        Subject::from_checked("vezha.notification.request".to_string())
    }

    // ---- the subscribe side

    /// Which kind `subject` is, by its exact shape; `None` for a subject that is none of them (a contract test's subject, a
    /// reply inbox, a malformed one under a registry family). [`Subjects::seal_of`] is the policy, and it is wider on purpose.
    pub fn kind_of(subject: &Subject) -> Option<SubjectKind> {
        let t = tokens(subject);
        match t.as_slice() {
            ["vezha", "cmd", id] if canonical_uuid(id).is_some() => Some(SubjectKind::Cmd),
            ["vezha", "config", id] if canonical_uuid(id).is_some() => Some(SubjectKind::Config),
            ["vezha", "tunnel", id, "to-agent", _, _] if canonical_uuid(id).is_some() => {
                Some(SubjectKind::TunnelToAgent)
            }
            ["vezha", "tunnel-out", _, _] | ["vezha", "tunnel-out", _, _, _] => {
                Some(SubjectKind::TunnelOut)
            }
            ["vezha", "tunnel-mode", _, id] if canonical_uuid(id).is_some() => {
                Some(SubjectKind::TunnelMode)
            }
            ["vezha", "telemetry", "accepted"] => Some(SubjectKind::TelemetryAccepted),
            ["vezha", "alert_rules", "changed"] => Some(SubjectKind::AlertRulesChanged),
            ["vezha", "alert-evaluator", "presence"] => Some(SubjectKind::Presence),
            ["vezha", "incident", "started"] => Some(SubjectKind::IncidentStarted),
            ["vezha", "incident", "resolved"] => Some(SubjectKind::IncidentResolved),
            ["vezha", "notification", "request"] => Some(SubjectKind::NotificationRequest),
            _ => None,
        }
    }

    /// How the payload of `subject` travels (the rules of the module doc): sealed under the five sealed families whatever the
    /// shape, sealed on a reply inbox, plain everywhere else.
    pub fn seal_of(subject: &Subject) -> Seal {
        let mut parts = subject.as_str().split('.');
        match (parts.next(), parts.next()) {
            (Some("vezha"), Some(family)) if SEALED_FAMILIES.contains(&family) => Seal::Sealed,
            (Some(INBOX_ROOT), Some(_)) => Seal::Sealed,
            _ => Seal::Plain,
        }
    }

    /// The server of a `vezha.cmd.<server>` subject.
    pub fn parse_cmd(subject: &Subject) -> Option<Uuid> {
        match tokens(subject).as_slice() {
            ["vezha", "cmd", id] => canonical_uuid(id),
            _ => None,
        }
    }

    /// The server of a `vezha.config.<server>` subject.
    pub fn parse_config(subject: &Subject) -> Option<Uuid> {
        match tokens(subject).as_slice() {
            ["vezha", "config", id] => canonical_uuid(id),
            _ => None,
        }
    }

    /// The parts of a `vezha.tunnel.<server>.to-agent.<session>.<kind>` subject (exactly six tokens: what the ingress node
    /// reads in `handle_nats_tunnel_with`, which also ignores a seventh and later).
    pub fn parse_tunnel_to_agent(subject: &Subject) -> Option<TunnelToAgentSubject> {
        match tokens(subject).as_slice() {
            ["vezha", "tunnel", id, "to-agent", session, kind] => Some(TunnelToAgentSubject {
                server: canonical_uuid(id)?,
                session: (*session).to_string(),
                kind: (*kind).to_string(),
            }),
            _ => None,
        }
    }

    /// The parts of a `vezha.tunnel-out.<session>.<kind>[.<owner>]` subject of the session `session` (`None` for another
    /// session or another shape). `owner` is everything after the kind, joined by dots, as `split_tunnel_out_subject` reads it.
    pub fn parse_tunnel_out(subject: &Subject, session: &str) -> Option<TunnelOutSubject> {
        let t = tokens(subject);
        match t.as_slice() {
            ["vezha", "tunnel-out", s, kind, rest @ ..] if *s == session => {
                Some(TunnelOutSubject {
                    session: (*s).to_string(),
                    kind: (*kind).to_string(),
                    owner: if rest.is_empty() {
                        None
                    } else {
                        Some(rest.join("."))
                    },
                })
            }
            _ => None,
        }
    }

    /// The session and the server of a `vezha.tunnel-mode.<session>.<server>` subject.
    pub fn parse_tunnel_mode(subject: &Subject) -> Option<(String, Uuid)> {
        match tokens(subject).as_slice() {
            ["vezha", "tunnel-mode", session, id] => {
                Some(((*session).to_string(), canonical_uuid(id)?))
            }
            _ => None,
        }
    }
}
