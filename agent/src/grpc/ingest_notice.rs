//! What the agent says when the server tells it to IGNORE its stream (VEZHA-208 E-UX1, e2e
//! finding 6).
//!
//! A server that holds no licence is online and enrolled, yet its agent is told `ingest_mode =
//! Ignore` and sends heartbeats only; the log used to say `Connected: ingest_mode=Ignore` and
//! `Policy update: ingest_mode=Ignore` and nothing else, so an operator watching the agent saw a
//! healthy connection and no data and had nothing to go on. This turns the mode and the reasons the
//! server listed (`Welcome.ignore_reasons`, `PolicyUpdate.ignore_reasons`) into one sentence that
//! says what the agent does and why, and a small pure rule for when to say it again (a policy
//! refresh comes every 30 s: only a CHANGE is worth a line).

use super::proto::{IgnoreReason, IngestMode};

/// What a policy update should add to the log, given what the agent was told before it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PolicyLog {
    /// Nothing new to say.
    Silent,
    /// The agent is (still, or now) ignored for these reasons: a warning.
    Ignored(String),
    /// The agent was ignored and is told to send telemetry again.
    SendingAgain,
}

/// The reason, in words, that an operator can act on.
fn reason_text(reason: i32) -> &'static str {
    match IgnoreReason::try_from(reason) {
        Ok(IgnoreReason::LicenseExpired) => {
            "this server has no active licence in Vezha, so nothing is stored for it: have a \
             licence issued or assigned to it (a free trial licence goes to the first server of a \
             customer only)"
        }
        Ok(IgnoreReason::PlatformPaused) => "the platform has paused this server",
        Ok(IgnoreReason::GeoBlocked) => "this server's address is blocked by a geo rule",
        Ok(IgnoreReason::IpMismatch) => {
            "this server is reached from another address than the one it is pinned to"
        }
        Ok(IgnoreReason::Unspecified) | Err(_) => "the server gave no reason",
    }
}

/// The sentence for a stream told to ignore, or `None` for an Active one. Mentions every distinct
/// reason, in the order the server listed them; a mode that is Ignore with no reason is the server's
/// own per-server setting.
pub(crate) fn ingest_notice(mode: IngestMode, reasons: &[i32]) -> Option<String> {
    if mode == IngestMode::Active {
        return None;
    }
    let mut why: Vec<&'static str> = Vec::new();
    for reason in reasons {
        let text = reason_text(*reason);
        if !why.contains(&text) {
            why.push(text);
        }
    }
    let why = if why.is_empty() {
        "this server is set to ignore telemetry".to_string()
    } else {
        why.join("; ")
    };
    Some(format!(
        "The server told this agent to IGNORE its stream: it sends heartbeats only, no telemetry, \
         although it is connected. Reason: {why}."
    ))
}

/// What a policy update adds to the log. `previous_mode` is the mode the agent was running in,
/// `previous_notice` the sentence it last logged on this stream (`None` when it has logged none).
/// The message loop starts with the sentence of the Welcome, so a stream that started ignored is
/// not announced again by its first refresh and a later change of the reasons is (E-UX2, F-1); an
/// ignored agent that has said nothing yet is told in words, whatever its previous mode was.
pub(crate) fn policy_log(
    previous_mode: IngestMode,
    previous_notice: Option<&str>,
    mode: IngestMode,
    reasons: &[i32],
) -> PolicyLog {
    match ingest_notice(mode, reasons) {
        None if previous_mode != IngestMode::Active => PolicyLog::SendingAgain,
        None => PolicyLog::Silent,
        Some(notice) => {
            let changed =
                previous_mode == IngestMode::Active || previous_notice != Some(notice.as_str());
            if changed {
                PolicyLog::Ignored(notice)
            } else {
                PolicyLog::Silent
            }
        }
    }
}
