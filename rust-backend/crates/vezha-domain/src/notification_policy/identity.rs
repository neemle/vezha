//! The identity of a notice (VEZHA-208 S9b): the text a receiver deduplicates a notice on, stable for ever. PERSISTED
//! (the outbox of the policy store) and compared across replicas, so the algorithm, the field order and the encoding
//! are a data migration, never a refactor (`the_identity_of_a_notice_is_pinned` holds a golden value).
//!
//! A notice is told apart by its kind, the alert keys it is about, the time the alert opened, the route, the target,
//! the step and the severity: the tuple the S9a QA handover names plus the severity (S9b QA F-1). A severity upgrade
//! inside an episode rebuilds the chains of the alert from step 0 at the same `opened_at`, and a severity only rises
//! inside an episode, so the severity separates every generation of the chains. Two notices of one alert episode never
//! share an identity; the same notice evaluated twice has the same one.
use super::types::{Notice, NoticeKind, Role, Severity, Target};
use sha2::{Digest, Sha256};
use std::fmt::Write;

/// The fixed word of a notice kind.
pub fn kind_word(kind: NoticeKind) -> &'static str {
    match kind {
        NoticeKind::Alert => "alert",
        NoticeKind::Escalation => "escalation",
        NoticeKind::Repeat => "repeat",
        NoticeKind::Clear => "clear",
        NoticeKind::Digest => "digest",
    }
}

/// The fixed word of a severity.
pub fn severity_word(severity: Severity) -> &'static str {
    match severity {
        Severity::Warning => "warning",
        Severity::Critical => "critical",
    }
}

/// The fixed word of a role.
pub fn role_word(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
        Role::Manager => "manager",
        Role::Viewer => "viewer",
    }
}

/// The text of a target: `channel:<id>`, `role:<word>` or `selection:<id>`.
pub fn target_text(target: &Target) -> String {
    match target {
        Target::Channel(id) => format!("channel:{id}"),
        Target::Role(role) => format!("role:{}", role_word(*role)),
        Target::Selection(id) => format!("selection:{id}"),
    }
}

/// The identity of `notice`: 64 lower-case hex digits of the SHA-256 of
/// `kind \n opened_at \n route-or-"-" \n target \n step \n severity \n` and then each alert key, one per line, in the
/// order the notice lists them.
pub fn notice_identity(notice: &Notice) -> String {
    let route = notice
        .route
        .map_or_else(|| "-".to_string(), |route| route.to_string());
    let mut text = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        kind_word(notice.kind),
        notice.opened_at,
        route,
        target_text(&notice.target),
        notice.step,
        severity_word(notice.severity)
    );
    for key in &notice.keys {
        text.push_str(&key.dedupe_key());
        text.push('\n');
    }
    sha256_hex(&text)
}

/// The SHA-256 of `text` as 64 lower-case hex digits.
pub(super) fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
