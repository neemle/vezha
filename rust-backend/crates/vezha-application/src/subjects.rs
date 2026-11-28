//! The typed subject of the event bus: [`Subject`] (a concrete address) and [`SubjectPattern`] (what a subscription
//! listens to), with the token rules of NATS (`a.b.c`; `*` stands for one token, `>` for the rest of the subject).
//!
//! O0 defines the TYPES only. The registry of the subject strings (`cmd(server)`, `tunnel_to_agent(..)`, `config(..)`,
//! `telemetry_accepted`, ...; they are an external contract with the agents and stay BYTE-IDENTICAL) arrives with O1
//! (`vezha-adapter-nats`), together with the arch-gate exemption for that one file: today the arch checker allows a
//! `"vezha.` literal in the adapters layer only, and this crate is the application layer, so a registry written here
//! would be a new `infra-literal-nats` finding.

use std::fmt;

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
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SubjectError::Empty => "empty subject",
            SubjectError::EmptyToken => "empty token in a subject",
            SubjectError::Whitespace => "whitespace or control character in a subject",
            SubjectError::WildcardInSubject => "wildcard in a concrete subject",
            SubjectError::MisplacedWildcard => "misplaced wildcard in a subject pattern",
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
