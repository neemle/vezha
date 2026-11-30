//! The typed subject of the event bus: [`Subject`] (a concrete address) and [`SubjectPattern`] (what a subscription
//! listens to), with the token rules of NATS (`a.b.c`; `*` stands for one token, `>` for the rest of the subject).
//!
//! O0 defined the TYPES. The registry of the subject strings (`cmd(server)`, `tunnel_to_agent(..)`, `config(..)`,
//! `telemetry_accepted`, ...; the wire between the backend nodes, BYTE-IDENTICAL to what the code spells today) is the
//! child module [`registry`] (O1a, `subjects/registry.rs`: the ONE file of the workspace outside the adapters that may
//! spell a `"vezha.` literal; `ci/arch/architecture.toml` has the single `[[ignore]]` entry of the rule
//! `infra-literal-nats` for exactly that path). Everything below is generic NATS subject syntax.

use std::fmt;

pub mod registry;

pub use registry::{Seal, SubjectKind, Subjects, TunnelOutSubject, TunnelToAgentSubject};

/// Why a string is not a subject or a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectError {
    /// The empty string.
    Empty,
    /// A token between two dots is empty (`a..b`, `.a`, `a.`).
    EmptyToken,
    /// A space, tab or other whitespace or control character.
    Whitespace,
    /// A concrete [`Subject`] holds `*` or `>`: wildcards are for [`SubjectPattern`].
    WildcardInSubject,
    /// A wildcard that is not a whole token (`a*`), or a `>` that is not the last token.
    MisplacedWildcard,
    /// A piece the registry puts into ONE token of a subject (a session id, a frame kind) holds a dot, so it would be
    /// several tokens.
    NotOneToken,
    /// A piece the registry puts into ONE token of a subject (a session id, a frame kind) is longer than
    /// [`registry::ONE_TOKEN_MAX_CHARS`] characters (F4 of the O1b QA: a NATS server closes a connection whose control line passes
    /// 4096 bytes, and no real session id or frame kind comes near the cap).
    TokenTooLong,
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SubjectError::Empty => "empty subject",
            SubjectError::EmptyToken => "empty token in a subject",
            SubjectError::Whitespace => "whitespace or control character in a subject",
            SubjectError::WildcardInSubject => "wildcard in a concrete subject",
            SubjectError::MisplacedWildcard => "misplaced wildcard in a subject pattern",
            SubjectError::NotOneToken => "a piece of a subject that must be one token holds a dot",
            SubjectError::TokenTooLong => "a piece of a subject is longer than 128 characters",
        })
    }
}

impl std::error::Error for SubjectError {}

fn check_common(text: &str) -> Result<(), SubjectError> {
    if text.is_empty() {
        return Err(SubjectError::Empty);
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SubjectError::Whitespace);
    }
    if text.split('.').any(str::is_empty) {
        return Err(SubjectError::EmptyToken);
    }
    Ok(())
}

/// A concrete subject: what a message is published to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subject(String);

impl Subject {
    /// Validates `text` as a concrete subject.
    pub fn new(text: impl Into<String>) -> Result<Self, SubjectError> {
        let text = text.into();
        check_common(&text)?;
        if text.split('.').any(|t| t == "*" || t == ">") {
            return Err(SubjectError::WildcardInSubject);
        }
        if text.contains(['*', '>']) {
            return Err(SubjectError::MisplacedWildcard);
        }
        Ok(Subject(text))
    }

    /// The subject as text, exactly as it goes on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A subject the registry built out of pieces it has already checked (a UUID, a token with no dot, no wildcard and no
    /// whitespace): no second validation. Only [`registry`] calls it.
    pub(crate) fn from_checked(text: String) -> Self {
        Subject(text)
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a subscription listens to: a subject that may hold `*` (one token) and a final `>` (one or more tokens).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SubjectPattern(String);

impl SubjectPattern {
    /// Validates `text` as a pattern.
    pub fn new(text: impl Into<String>) -> Result<Self, SubjectError> {
        let text = text.into();
        check_common(&text)?;
        let tokens: Vec<&str> = text.split('.').collect();
        let last = tokens.len() - 1;
        for (i, token) in tokens.iter().enumerate() {
            let has_wildcard = token.contains(['*', '>']);
            let whole = *token == "*" || (*token == ">" && i == last);
            if has_wildcard && !whole {
                return Err(SubjectError::MisplacedWildcard);
            }
        }
        Ok(SubjectPattern(text))
    }

    /// The pattern that matches `subject` and nothing else.
    pub fn exact(subject: &Subject) -> Self {
        SubjectPattern(subject.0.clone())
    }

    /// The pattern as text, exactly as it goes on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A pattern the registry built out of pieces it has already checked: no second validation. Only [`registry`] calls it.
    pub(crate) fn from_checked(text: String) -> Self {
        SubjectPattern(text)
    }

    /// Whether `subject` is covered by this pattern (NATS rules: tokens are compared one by one, `*` takes exactly
    /// one token, a final `>` takes one or more).
    pub fn matches(&self, subject: &Subject) -> bool {
        let mut pattern = self.0.split('.');
        let mut tokens = subject.0.split('.');
        loop {
            match (pattern.next(), tokens.next()) {
                (Some(">"), Some(_)) => return true,
                (Some("*"), Some(_)) => {}
                (Some(p), Some(t)) if p == t => {}
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}

impl fmt::Display for SubjectPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&Subject> for SubjectPattern {
    fn from(subject: &Subject) -> Self {
        SubjectPattern::exact(subject)
    }
}
