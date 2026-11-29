//! The error of this adapter, produced in ONE place from what the driver and the pool say (VEZHA-35 SP, section 6).
//!
//! `RepoError` is the adapter's own enum for now: the application layer (`vezha-application`, VEZHA-36 O0) will own
//! the error type of the ports, and PG1 maps this one onto it. The mapping reads the SQLSTATE (diesel 2.4:
//! `DatabaseErrorInformation::sqlstate()`), never the text of a message, which the server translates. A constraint
//! name is the one thing taken from the server's text-free fields (`constraint_name()`), because the callers
//! classify a violation by it (`issue_license_error`: which unique index fired).
//!
//! Nothing bound to a statement reaches an error here: the server's `details()` (`Key (email)=(x@y) already exists`)
//! and its `message()` (which may quote an input value) are NOT copied. An unclassified database error carries the
//! SQLSTATE and the driver's error kind only.

use std::fmt;

use diesel::pg::sql_state;
use diesel::result::{DatabaseErrorKind, Error as DieselError};

/// Why a pooled connection could not be handed out or a statement ran on a connection that was gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// Every place of the pool was taken for as long as the caller's bound (the pool's 503).
    Exhausted,
    /// A connect failed a moment ago and no new attempt is made inside the hold-off window (VEZHA-214).
    HeldOff,
    /// The connect failed, was refused or ran out of its bound.
    Connect,
    /// The connection was closed or cut under the statement.
    Closed,
}

/// What a repository operation can fail with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoError {
    /// The row asked for does not exist (`diesel::result::Error::NotFound`).
    NotFound,
    /// SQLSTATE 23505: a unique index or key fired; `constraint` is the name the server reports.
    UniqueViolation { constraint: Option<String> },
    /// SQLSTATE 23503: a foreign key fired.
    ForeignKeyViolation { constraint: Option<String> },
    /// SQLSTATE 23502: a NOT NULL column got a null; `column` is the name the server reports.
    NotNullViolation { column: Option<String> },
    /// SQLSTATE 57014 (`statement_timeout`, a cancelled statement) or 55P03 (`lock_timeout`): the server gave up.
    Timeout,
    /// No connection, or the one the statement was on is gone.
    Unavailable(Unavailable),
    /// Anything else. The text holds the SQLSTATE and the driver's error kind, never a bound value.
    Internal(String),
}

impl RepoError {
    /// Is this a failure of the connection or the pool (a caller may retry it; a constraint violation it may not)?
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::UniqueViolation { constraint } => {
                write!(f, "unique violation (constraint {})", name(constraint))
            }
            Self::ForeignKeyViolation { constraint } => {
                write!(f, "foreign key violation (constraint {})", name(constraint))
            }
            Self::NotNullViolation { column } => {
                write!(f, "not-null violation (column {})", name(column))
            }
            Self::Timeout => f.write_str("the database gave up on the statement (timeout)"),
            Self::Unavailable(why) => write!(f, "database unavailable ({why:?})"),
            Self::Internal(text) => write!(f, "database error: {text}"),
        }
    }
}

fn name(n: &Option<String>) -> &str {
    n.as_deref().unwrap_or("unnamed")
}

impl std::error::Error for RepoError {}

impl From<DieselError> for RepoError {
    fn from(error: DieselError) -> Self {
        match error {
            DieselError::NotFound => Self::NotFound,
            // the connection's transaction state is unusable: nothing more can run on it
            DieselError::BrokenTransactionManager => Self::Unavailable(Unavailable::Closed),
            DieselError::DatabaseError(kind, info) => {
                let state = info.sqlstate();
                match (state, kind) {
                    (Some(sql_state::UNIQUE_VIOLATION), _) => Self::UniqueViolation {
                        constraint: info.constraint_name().map(str::to_owned),
                    },
                    (Some(sql_state::FOREIGN_KEY_VIOLATION), _) => Self::ForeignKeyViolation {
                        constraint: info.constraint_name().map(str::to_owned),
                    },
                    (Some(sql_state::NOT_NULL_VIOLATION), _) => Self::NotNullViolation {
                        column: info.column_name().map(str::to_owned),
                    },
                    (Some(sql_state::QUERY_CANCELED | sql_state::LOCK_NOT_AVAILABLE), _) => {
                        Self::Timeout
                    }
                    // a connection that went away under the statement: the driver says it by the kind (a
                    // closed socket has no SQLSTATE: `UnableToSendCommand` with the driver's text), and the
                    // server by the connection classes 08xxx / 57P01..03 (admin shutdown, crash, starting up)
                    (
                        _,
                        DatabaseErrorKind::ClosedConnection
                        | DatabaseErrorKind::UnableToSendCommand,
                    ) => Self::Unavailable(Unavailable::Closed),
                    (
                        Some(
                            sql_state::ADMIN_SHUTDOWN
                            | sql_state::CRASH_SHUTDOWN
                            | sql_state::CANNOT_CONNECT_NOW
                            | sql_state::CONNECTION_EXCEPTION
                            | sql_state::CONNECTION_DOES_NOT_EXIST
                            | sql_state::CONNECTION_FAILURE,
                        ),
                        _,
                    ) => Self::Unavailable(Unavailable::Closed),
                    (state, kind) => Self::Internal(format!(
                        "sqlstate {} ({kind:?})",
                        state.map_or_else(|| "none".to_owned(), |s| format!("{s:?}"))
                    )),
                }
            }
            // an error of our own side (a value that does not fit its type, a query that cannot be built): the
            // text is the library's and holds no bound value
            other => Self::Internal(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::result::{DatabaseErrorInformation, SqlState};

    /// What the driver hands over for a server error: the fields the mapping reads, and a `details` / `message`
    /// that carry a value the mapping must not copy.
    struct Info {
        state: Option<SqlState>,
        constraint: Option<&'static str>,
        column: Option<&'static str>,
    }
    impl DatabaseErrorInformation for Info {
        fn message(&self) -> &str {
            "invalid input value: \"secret-value-1\""
        }
        fn details(&self) -> Option<&str> {
            Some("Key (email)=(secret-value-2) already exists.")
        }
        fn hint(&self) -> Option<&str> {
            None
        }
        fn table_name(&self) -> Option<&str> {
            None
        }
        fn column_name(&self) -> Option<&str> {
            self.column
        }
        fn constraint_name(&self) -> Option<&str> {
            self.constraint
        }
        fn statement_position(&self) -> Option<i32> {
            None
        }
        fn sqlstate(&self) -> Option<SqlState> {
            self.state
        }
    }

    fn db(
        kind: DatabaseErrorKind,
        state: &str,
        constraint: Option<&'static str>,
        column: Option<&'static str>,
    ) -> DieselError {
        DieselError::DatabaseError(
            kind,
            Box::new(Info {
                state: state.parse().ok(),
                constraint,
                column,
            }),
        )
    }

    #[test]
    fn a_unique_violation_carries_the_constraint_name() {
        let e = RepoError::from(db(
            DatabaseErrorKind::UniqueViolation,
            "23505",
            Some("app_users_email_key"),
            None,
        ));
        assert_eq!(
            e,
            RepoError::UniqueViolation {
                constraint: Some("app_users_email_key".into())
            }
        );
        // by the SQLSTATE, not by the kind the driver derived: an unknown kind with 23505 is the same
        let e = RepoError::from(db(DatabaseErrorKind::Unknown, "23505", None, None));
        assert_eq!(e, RepoError::UniqueViolation { constraint: None });
    }

    #[test]
    fn foreign_key_and_not_null_violations() {
        let e = RepoError::from(db(
            DatabaseErrorKind::ForeignKeyViolation,
            "23503",
            Some("servers_cluster_id_fkey"),
            None,
        ));
        assert_eq!(
            e,
            RepoError::ForeignKeyViolation {
                constraint: Some("servers_cluster_id_fkey".into())
            }
        );
        let e = RepoError::from(db(
            DatabaseErrorKind::NotNullViolation,
            "23502",
            None,
            Some("name"),
        ));
        assert_eq!(
            e,
            RepoError::NotNullViolation {
                column: Some("name".into())
            }
        );
    }

    #[test]
    fn a_cancelled_statement_and_a_lock_timeout_are_timeouts() {
        assert_eq!(
            RepoError::from(db(DatabaseErrorKind::Unknown, "57014", None, None)),
            RepoError::Timeout
        );
        assert_eq!(
            RepoError::from(db(DatabaseErrorKind::Unknown, "55P03", None, None)),
            RepoError::Timeout
        );
    }

    #[test]
    fn a_closed_connection_is_unavailable() {
        for e in [
            db(DatabaseErrorKind::ClosedConnection, "08006", None, None),
            // what diesel-async makes of a socket that is gone: no SQLSTATE, the driver's text
            DieselError::DatabaseError(
                DatabaseErrorKind::UnableToSendCommand,
                Box::new("connection closed".to_string()),
            ),
            db(DatabaseErrorKind::Unknown, "57P01", None, None),
            DieselError::BrokenTransactionManager,
        ] {
            assert_eq!(
                RepoError::from(e),
                RepoError::Unavailable(Unavailable::Closed)
            );
        }
    }

    #[test]
    fn not_found_and_the_rest() {
        assert_eq!(RepoError::from(DieselError::NotFound), RepoError::NotFound);
        let e = RepoError::from(db(
            DatabaseErrorKind::CheckViolation,
            "23514",
            Some("c"),
            None,
        ));
        assert!(
            matches!(&e, RepoError::Internal(t) if t.contains("23514")),
            "{e:?}"
        );
    }

    #[test]
    fn no_server_text_or_bound_value_reaches_an_unclassified_error() {
        let e = RepoError::from(db(DatabaseErrorKind::Unknown, "22P02", None, None));
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("secret-value"), "{shown}");
        // and the classified ones copy the constraint name only
        let shown = format!(
            "{:?}",
            RepoError::from(db(
                DatabaseErrorKind::UniqueViolation,
                "23505",
                Some("k"),
                None
            ))
        );
        assert!(!shown.contains("secret-value"), "{shown}");
    }

    #[test]
    fn only_the_connection_failures_say_a_retry_may_help() {
        assert!(RepoError::Unavailable(Unavailable::Connect).is_unavailable());
        assert!(!RepoError::Timeout.is_unavailable());
        assert!(!RepoError::UniqueViolation { constraint: None }.is_unavailable());
    }
}
