//! The error every persistence port shares (VEZHA-35 PG1): what a repository operation can fail with, as the CALLER may act
//! on it. The adapter produces it in ONE place from the SQLSTATE and the pool's refusals, never from the text of a server
//! message; this crate defines no text that holds a bound value, a connection string or a row, and neither may an adapter
//! put one in a variant ([`RepoError::Internal`] carries the SQLSTATE and the driver's error kind at most).
//!
//! The classes are the ones a handler decides on today:
//!
//! * [`RepoError::Unavailable`]: no connection could be had (the pool is full, a reconnect failed a moment ago or just now,
//!   the database is starting up or full): NOTHING ran, the request may be retried later. The HTTP layer's 503.
//! * [`RepoError::ConnectionLost`]: a connection was closed or cut under the statement: the outcome is unknown.
//! * [`RepoError::Timeout`] and [`RepoError::LockNotAvailable`]: the server gave up on a statement (`statement_timeout`,
//!   a cancel), or could not take a lock (`lock_timeout` or a `NOWAIT` statement: one SQLSTATE, two causes). Callers that
//!   treat the two alike use [`RepoError::is_timeout`].
//! * [`RepoError::Retryable`]: a serialization failure or a deadlock victim: the WHOLE unit of work may be run again.
//! * [`RepoError::Conflict`], [`RepoError::Reference`], [`RepoError::NotNull`]: a unique, foreign key or not-null
//!   constraint refused the write, with the name the server reports.
//! * [`RepoError::Internal`]: anything else.

use std::fmt;

use crate::error::NotWired;

/// Why a repository operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoError {
    /// No connection could be had; nothing ran. The text names the reason (pool exhausted, held off, connect failed),
    /// never a connection string.
    Unavailable(String),
    /// The connection was closed or cut under the statement (or its transaction state became unusable).
    ConnectionLost,
    /// The server gave up on the statement (`statement_timeout`, a cancelled statement).
    Timeout,
    /// A lock could not be taken (`lock_timeout`, or a `NOWAIT` statement: SQLSTATE 55P03 says both).
    LockNotAvailable,
    /// A serialization failure or a deadlock: the whole unit of work may be retried.
    Retryable,
    /// A unique constraint refused the write.
    Conflict {
        /// The constraint the server names.
        constraint: Option<String>,
    },
    /// A foreign key refused the write (a referenced row is missing, or a row still references this one).
    Reference {
        /// The constraint the server names.
        constraint: Option<String>,
    },
    /// A NOT NULL column got a null.
    NotNull {
        /// The column the server names.
        column: Option<String>,
    },
    /// Anything else: the SQLSTATE and the driver's error kind, the server's message for the classes that name an object and
    /// cannot quote a value (42xxx, 0Axxx, 58xxx, XXxxx) and the constraint name of class 23; never a bound value.
    Internal(String),
    /// No adapter is wired ([`crate::Ports::unwired`]).
    NotWired(NotWired),
}

impl RepoError {
    /// Did the server give up on a statement or on a lock (the two retention workers treat both as "too slow, later")?
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout | Self::LockNotAvailable)
    }

    /// Is this a failure to GET a connection (nothing ran)?
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "database unavailable ({why})"),
            Self::ConnectionLost => {
                f.write_str("the database connection was lost under the statement")
            }
            Self::Timeout => f.write_str("the database gave up on the statement (timeout)"),
            Self::LockNotAvailable => f.write_str("a database lock could not be taken"),
            Self::Retryable => f.write_str("the database asks for the unit of work to be retried"),
            Self::Conflict { constraint } => {
                write!(f, "unique violation (constraint {})", named(constraint))
            }
            Self::Reference { constraint } => {
                write!(
                    f,
                    "foreign key violation (constraint {})",
                    named(constraint)
                )
            }
            Self::NotNull { column } => write!(f, "not-null violation (column {})", named(column)),
            Self::Internal(text) => write!(f, "database error: {text}"),
            Self::NotWired(e) => fmt::Display::fmt(e, f),
        }
    }
}

fn named(name: &Option<String>) -> &str {
    name.as_deref().unwrap_or("unnamed")
}

impl std::error::Error for RepoError {}
