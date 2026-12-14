//! The error of this adapter, produced in ONE place from what the driver and the pool say (VEZHA-35 SP, section 6).
//!
//! `RepoError` is what the repositories of this crate fail with internally and what [`crate::PgPool::get_as`] answers; the
//! port error the application sees is `vezha_application::RepoError`, a coarser enum, and `From<RepoError>` below maps one
//! onto the other. The mapping reads the SQLSTATE (diesel 2.4: `DatabaseErrorInformation::sqlstate()`), never the text of a
//! message, which the server translates. A constraint name is the one thing taken from the server's text-free fields
//! (`constraint_name()`), because the callers classify a violation by it (`issue_license_error`: which unique index fired).
//!
//! Nothing bound to a statement reaches an error here: the server's `details()` (`Key (email)=(x@y) already exists`) and its
//! `message()` (which may quote an input value: a 22P02 says `invalid input syntax for type uuid: "<the value>"`) are NOT
//! copied. An unclassified database error carries the SQLSTATE and the driver's error kind, plus the message of the classes that
//! cannot quote a value (42xxx, 0Axxx, 58xxx, XXxxx) and the constraint name of class 23 (see `unclassified`). The raw
//! `diesel::result::Error` DOES carry them (VEZHA-35 PG0b QA F6), so it never leaves this crate: every public item answers
//! [`RepoError`], and the source scan `a_raw_driver_error_is_in_no_public_signature` (`tests/qa_pg1_boundary.rs`) says so.
//!
//! The SQLSTATE table (PG1, QA F4: before it, 40001, 40P01, 53300, 08001 / 08004 / 08007 / 08P01 and 25P02 were `Internal`
//! and 55P03 was a `Timeout`):
//!
//! | SQLSTATE | meaning | variant |
//! |---|---|---|
//! | 23505 / 23503 / 23502 | unique / foreign key / not null | `UniqueViolation` / `ForeignKeyViolation` / `NotNullViolation` |
//! | 57014 | cancelled (`statement_timeout`) | `Timeout` |
//! | 55P03 | lock not available (`lock_timeout` AND `NOWAIT`: the code says both) | `LockNotAvailable` |
//! | 40001 / 40P01 | serialization failure / deadlock victim: the whole unit may be run again | `Retryable` |
//! | 08001 / 08004 | the connection could not be established / was refused | `Unavailable(Connect)` |
//! | 08000 / 08003 / 08006 / 08007 / 08P01, 57P01 / 57P02 / 57P03 | connection exception, shutdown, starting up | `Unavailable(Closed)` |
//! | 25P02 | the transaction is aborted: nothing more can run on that connection | `Unavailable(Closed)` |
//! | class 53 (53000 / 53100 / 53200 / 53300 / 53400) | out of resources: connections, disk, memory | `Unavailable(Overloaded)` |

use std::fmt;

use diesel::pg::sql_state;
use diesel::result::{DatabaseErrorKind, Error as DieselError};

/// Why a pooled connection could not be handed out or a statement ran on a connection that was gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// Every place of the pool was taken for as long as the caller's bound (the pool's 503), or the pool is closed.
    Exhausted,
    /// A connect failed a moment ago and no new attempt is made inside the hold-off window (VEZHA-214); the cause is the
    /// failure that started the window (the driver's text: it holds no connection string), when the pool knows it.
    HeldOff(Option<String>),
    /// The connect failed, was refused or ran out of its bound; the cause is the driver's text (no connection string).
    Connect(Option<String>),
    /// The connection was closed or cut under the statement, or its transaction state is unusable.
    Closed,
    /// The server is out of connections, memory or disk (SQLSTATE class 53).
    Overloaded,
    /// A statement was sent and NO ANSWER came within the client's own bound ([`crate::PgPool::statement_bound`]: the pool's server-side
    /// statement bound plus a grace, VEZHA-29 S-RAW-13c, QF-2 of the S-RAW-13b QA): the packets are being swallowed (a black hole), the
    /// server's own `statement_timeout` cannot fire, and the kernel's `tcp_user_timeout` is still seconds away. The call was cut and its
    /// connection is thrown away (it may still hold the statement in flight: it is never given back to the pool, see
    /// [`RepoError::condemns_the_connection`]); whether the server ran the statement is NOT known, which is why a caller does not retry
    /// it as if it had not.
    Unanswered,
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("pool exhausted"),
            Self::HeldOff(None) => f.write_str("held off after a recent connect failure"),
            Self::HeldOff(Some(cause)) => {
                write!(f, "held off after a recent connect failure: {cause}")
            }
            Self::Connect(None) => f.write_str("connect failed"),
            Self::Connect(Some(cause)) => write!(f, "connect failed: {cause}"),
            Self::Closed => f.write_str("connection closed"),
            Self::Overloaded => f.write_str("server out of resources"),
            Self::Unanswered => f.write_str("no answer within the statement bound"),
        }
    }
}

/// Why a unit of work may be run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retryable {
    /// SQLSTATE 40001.
    SerializationFailure,
    /// SQLSTATE 40P01: this transaction was the deadlock's victim.
    Deadlock,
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
    /// SQLSTATE 57014 (`statement_timeout`, a cancelled statement): the server gave up on the statement.
    Timeout,
    /// SQLSTATE 55P03: a lock could not be taken, by `lock_timeout` or by a `NOWAIT` statement (one code, two causes: use
    /// [`RepoError::is_timeout`] where the two are the same to the caller).
    LockNotAvailable,
    /// SQLSTATE 40001 or 40P01: the whole unit of work may be run again.
    Retryable(Retryable),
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

    /// Did the server give up on a statement or on a lock (the two retention workers treat both as "too slow, later")?
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout | Self::LockNotAvailable)
    }

    /// Must the connection this error came from be thrown away rather than given back to the pool?
    pub fn condemns_the_connection(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(Unavailable::Closed | Unavailable::Unanswered)
        )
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
            Self::LockNotAvailable => f.write_str("a database lock could not be taken"),
            Self::Retryable(why) => write!(f, "the unit of work may be retried ({why:?})"),
            Self::Unavailable(why) => write!(f, "database unavailable ({why})"),
            Self::Internal(text) => write!(f, "database error: {text}"),
        }
    }
}

fn name(n: &Option<String>) -> &str {
    n.as_deref().unwrap_or("unnamed")
}

impl std::error::Error for RepoError {}

/// The port error the application sees. `NotFound` has no counterpart (a port answers `Option` / `bool` for a missing
/// row): a repository that lets it through is a bug, and it is reported as such.
impl From<RepoError> for vezha_application::RepoError {
    fn from(error: RepoError) -> Self {
        use vezha_application::RepoError as Port;
        match error {
            RepoError::NotFound => {
                Port::Internal("a row that a statement required was not found".into())
            }
            RepoError::UniqueViolation { constraint } => Port::Conflict { constraint },
            RepoError::ForeignKeyViolation { constraint } => Port::Reference { constraint },
            RepoError::NotNullViolation { column } => Port::NotNull { column },
            RepoError::Timeout => Port::Timeout,
            RepoError::LockNotAvailable => Port::LockNotAvailable,
            RepoError::Retryable(_) => Port::Retryable,
            // an unanswered statement is a connection the client cut (S-RAW-13c): the caller's view is the same as a connection lost under
            // the statement, and it must NOT read as `Unavailable` (that is "no connection could be had, nothing ran")
            RepoError::Unavailable(Unavailable::Closed | Unavailable::Unanswered) => {
                Port::ConnectionLost
            }
            // class 53 at statement time (VEZHA-35 PG2b, PG2a QA F-3): the one "unavailable" an operator must see
            RepoError::Unavailable(Unavailable::Overloaded) => Port::Overloaded,
            RepoError::Unavailable(why) => Port::Unavailable(why.to_string()),
            RepoError::Internal(text) => Port::Internal(text),
        }
    }
}

/// The longest server message an unclassified error carries (characters): a message of the classes below is a sentence about
/// an object, not a document.
const SERVER_MESSAGE_LIMIT: usize = 200;

/// The text of an error no variant stands for (PG1 QA F-1, closed at the PG1 integration): the SQLSTATE and the driver's error
/// kind, plus what the operator needs to see WHAT failed and a value cannot ride on:
///
/// * the server's MESSAGE for the classes whose message names an object or a feature and never quotes a bound value: `42xxx`
///   (syntax error or access rule: `column "x" does not exist`), `0Axxx` (feature not supported), `58xxx` (system error: a file
///   or a path) and `XXxxx` (internal error);
/// * the CONSTRAINT name for class `23` (an integrity violation that has no variant of its own, e.g. 23514 check, 23P01
///   exclusion): it is a name from the schema, as the 23505 / 23503 variants already carry;
/// * nothing else: the message of every other class (22xxx data exception: `invalid input syntax for type uuid: "<the value>"`,
///   `P0001` raised by a trigger, ...) may quote a bound value and stays out, as the server's `details()` always does.
fn unclassified(
    state: Option<diesel::result::SqlState>,
    kind: DatabaseErrorKind,
    info: &dyn diesel::result::DatabaseErrorInformation,
) -> String {
    let mut text = format!(
        "sqlstate {} ({kind:?})",
        state
            .as_ref()
            .map_or_else(|| "none".to_owned(), |s| format!("{s:?}"))
    );
    let class = state.as_ref().map(|s| s.class().as_str().to_owned());
    match class.as_deref() {
        Some("42" | "0A" | "58" | "XX") => {
            let message: String = info
                .message()
                .chars()
                .filter(|c| !c.is_control())
                .take(SERVER_MESSAGE_LIMIT)
                .collect();
            if !message.is_empty() {
                text.push_str(&format!(": {message}"));
            }
        }
        Some("23") => {
            if let Some(constraint) = info.constraint_name() {
                text.push_str(&format!(", constraint {constraint:?}"));
            }
        }
        _ => {}
    }
    text
}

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
                    (Some(sql_state::QUERY_CANCELED), _) => Self::Timeout,
                    (Some(sql_state::LOCK_NOT_AVAILABLE), _) => Self::LockNotAvailable,
                    (Some(sql_state::T_R_SERIALIZATION_FAILURE), _) => {
                        Self::Retryable(Retryable::SerializationFailure)
                    }
                    (Some(sql_state::T_R_DEADLOCK_DETECTED), _) => {
                        Self::Retryable(Retryable::Deadlock)
                    }
                    // the transaction is aborted and every later statement on this connection fails the same way
                    (Some(sql_state::IN_FAILED_SQL_TRANSACTION), _) => {
                        Self::Unavailable(Unavailable::Closed)
                    }
                    // the connection could not be established / was refused
                    (
                        Some(
                            sql_state::SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION
                            | sql_state::SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION,
                        ),
                        _,
                    ) => Self::Unavailable(Unavailable::Connect(None)),
                    // a connection that went away under the statement: the driver says it by the kind (a closed socket
                    // has no SQLSTATE: `UnableToSendCommand` with the driver's text), and the server by the connection
                    // class 08 (08000 / 08003 / 08006 / 08007 / 08P01) and 57P01..03 (admin shutdown, crash, starting up)
                    (Some(s), _) if s.class().as_str() == "08" => {
                        Self::Unavailable(Unavailable::Closed)
                    }
                    (
                        Some(
                            sql_state::ADMIN_SHUTDOWN
                            | sql_state::CRASH_SHUTDOWN
                            | sql_state::CANNOT_CONNECT_NOW,
                        ),
                        _,
                    ) => Self::Unavailable(Unavailable::Closed),
                    // out of connections, memory or disk
                    (Some(s), _) if s.class().as_str() == "53" => {
                        Self::Unavailable(Unavailable::Overloaded)
                    }
                    (
                        _,
                        DatabaseErrorKind::ClosedConnection
                        | DatabaseErrorKind::UnableToSendCommand,
                    ) => Self::Unavailable(Unavailable::Closed),
                    (state, kind) => Self::Internal(unclassified(state, kind, &*info)),
                }
            }
            // an error of our own side (a value that does not fit its type, a query that cannot be built): the text is
            // the library's and holds no bound value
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
        message: &'static str,
    }
    const SECRET_MESSAGE: &str = "invalid input value: \"secret-value-1\"";
    impl DatabaseErrorInformation for Info {
        fn message(&self) -> &str {
            self.message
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
        db_message(kind, state, constraint, column, SECRET_MESSAGE)
    }

    fn db_message(
        kind: DatabaseErrorKind,
        state: &str,
        constraint: Option<&'static str>,
        column: Option<&'static str>,
        message: &'static str,
    ) -> DieselError {
        DieselError::DatabaseError(
            kind,
            Box::new(Info {
                state: state.parse().ok(),
                constraint,
                column,
                message,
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
    fn a_cancelled_statement_is_a_timeout_and_a_lock_that_cannot_be_taken_is_not() {
        assert_eq!(
            RepoError::from(db(DatabaseErrorKind::Unknown, "57014", None, None)),
            RepoError::Timeout
        );
        // 55P03 is `lock_timeout` AND a `NOWAIT` that found the row locked: not a statement timeout (QA F4)
        let lock = RepoError::from(db(DatabaseErrorKind::Unknown, "55P03", None, None));
        assert_eq!(lock, RepoError::LockNotAvailable);
        assert_ne!(lock, RepoError::Timeout);
        // the call sites that treat the two alike (the retention workers) ask `is_timeout`
        assert!(lock.is_timeout() && RepoError::Timeout.is_timeout());
        assert!(!RepoError::Retryable(Retryable::Deadlock).is_timeout());
    }

    #[test]
    fn serialization_failures_and_deadlocks_are_retryable() {
        assert_eq!(
            RepoError::from(db(
                DatabaseErrorKind::SerializationFailure,
                "40001",
                None,
                None
            )),
            RepoError::Retryable(Retryable::SerializationFailure)
        );
        assert_eq!(
            RepoError::from(db(DatabaseErrorKind::Unknown, "40P01", None, None)),
            RepoError::Retryable(Retryable::Deadlock)
        );
        // the other codes of the class are not a reason to run the unit again
        let e = RepoError::from(db(DatabaseErrorKind::Unknown, "40002", None, None));
        assert!(matches!(e, RepoError::Internal(_)), "{e:?}");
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

    /// QA F4: the rows of the table in the module text, one by one.
    #[test]
    fn the_sqlstate_table() {
        use Unavailable::{Closed, Connect, Overloaded};
        let unavailable = |why| RepoError::Unavailable(why);
        for (state, expected) in [
            // connection could not be established / refused: a connect failure
            ("08001", unavailable(Connect(None))),
            ("08004", unavailable(Connect(None))),
            // the rest of class 08 and the shutdown codes: the connection is gone
            ("08000", unavailable(Closed)),
            ("08003", unavailable(Closed)),
            ("08006", unavailable(Closed)),
            ("08007", unavailable(Closed)),
            ("08P01", unavailable(Closed)),
            ("57P01", unavailable(Closed)),
            ("57P02", unavailable(Closed)),
            ("57P03", unavailable(Closed)),
            // the transaction is aborted: the connection is of no further use
            ("25P02", unavailable(Closed)),
            // class 53: out of resources
            ("53000", unavailable(Overloaded)),
            ("53100", unavailable(Overloaded)),
            ("53200", unavailable(Overloaded)),
            ("53300", unavailable(Overloaded)),
            ("53400", unavailable(Overloaded)),
            ("57014", RepoError::Timeout),
            ("55P03", RepoError::LockNotAvailable),
            (
                "40001",
                RepoError::Retryable(Retryable::SerializationFailure),
            ),
            ("40P01", RepoError::Retryable(Retryable::Deadlock)),
        ] {
            assert_eq!(
                RepoError::from(db(DatabaseErrorKind::Unknown, state, None, None)),
                expected,
                "SQLSTATE {state}"
            );
        }
        // and what stays unclassified: the neighbours of the classified codes
        for state in [
            "22P02", "22023", "42601", "42P01", "40002", "40003", "54000", "55006", "57P04",
            "25001", "52000",
        ] {
            let e = RepoError::from(db(DatabaseErrorKind::Unknown, state, None, None));
            assert!(
                matches!(&e, RepoError::Internal(t) if t.contains(state)),
                "SQLSTATE {state}: {e:?}"
            );
        }
    }

    #[test]
    fn only_a_closed_or_an_unanswered_connection_is_thrown_away() {
        assert!(RepoError::Unavailable(Unavailable::Closed).condemns_the_connection());
        // S-RAW-13c: a statement the client gave up on may still be in flight on its connection, which must never be handed out again
        assert!(RepoError::Unavailable(Unavailable::Unanswered).condemns_the_connection());
        for e in [
            RepoError::Timeout,
            RepoError::LockNotAvailable,
            RepoError::Retryable(Retryable::Deadlock),
            RepoError::Unavailable(Unavailable::Overloaded),
            RepoError::UniqueViolation { constraint: None },
            RepoError::Internal("x".into()),
        ] {
            assert!(!e.condemns_the_connection(), "{e:?}");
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

    /// QA F6: the secret-looking values the server puts in its messages reach NO variant, whatever the SQLSTATE, and none
    /// reaches the port error either (the one the handlers log and map). The classes whose message is logged on purpose
    /// (F-1: 42xxx, 0Axxx, 58xxx, XXxxx) are not in this list: `the_message_of_a_class_that_cannot_quote_a_value_is_logged`.
    #[test]
    fn no_state_copies_the_server_text_into_the_error_or_the_port_error() {
        for state in [
            "22P02", "22023", "22003", "22021", "22001", "23505", "23503", "23502", "23514",
            "23P01", "40001", "40P01", "55P03", "57014", "08001", "08006", "25P02", "53300",
            "P0001", "P0002", "21000", "2D000", "09000", "26000", "28000", "3D000", "44000",
        ] {
            let e = RepoError::from(db(DatabaseErrorKind::Unknown, state, Some("c"), Some("k")));
            let port: vezha_application::RepoError = e.clone().into();
            let shown = format!("{e} {e:?} {port} {port:?}");
            assert!(!shown.contains("secret-value"), "SQLSTATE {state}: {shown}");
        }
    }

    /// F-1 (PG1 QA, closed at the PG1 integration): an unclassified error used to say `sqlstate SqlState("42703") (Unknown)` and
    /// nothing else. The message of a class that names an object or a feature and cannot quote a bound value (42xxx, 0Axxx, 58xxx,
    /// XXxxx) is logged, and the constraint name of class 23 (a name from the schema).
    #[test]
    fn the_message_of_a_class_that_cannot_quote_a_value_is_logged() {
        for (state, message) in [
            ("42703", "column \"nosuch\" does not exist"),
            ("42P01", "relation \"process_favorites_x\" does not exist"),
            ("42601", "syntax error at or near \"FROM\""),
            ("0A000", "cannot use a thing here"),
            ("58030", "could not write to file \"base/1/2\""),
            ("XX000", "unexpected internal error"),
        ] {
            let e = RepoError::from(db_message(
                DatabaseErrorKind::Unknown,
                state,
                None,
                None,
                message,
            ));
            let shown = e.to_string();
            assert!(shown.contains(state), "{shown}");
            assert!(shown.contains(message), "SQLSTATE {state}: {shown}");
            let port: vezha_application::RepoError = e.into();
            assert!(port.to_string().contains(message), "{port}");
        }
        // the constraint name of an integrity violation that has no variant of its own
        let shown = RepoError::from(db(
            DatabaseErrorKind::CheckViolation,
            "23514",
            Some("favorites_pattern_check"),
            None,
        ))
        .to_string();
        assert!(shown.contains("23514"), "{shown}");
        assert!(shown.contains("favorites_pattern_check"), "{shown}");
        assert!(!shown.contains("secret-value"), "{shown}");
        // the message of the same classes is bounded and carries no control character (a line of the log stays one line)
        let long = "x".repeat(5000);
        let long: &'static str = Box::leak(long.into_boxed_str());
        let shown = RepoError::from(db_message(
            DatabaseErrorKind::Unknown,
            "42703",
            None,
            None,
            long,
        ))
        .to_string();
        assert!(shown.len() < 400, "{}", shown.len());
        let shown = RepoError::from(db_message(
            DatabaseErrorKind::Unknown,
            "42703",
            None,
            None,
            "line one\nline two\r\u{1b}[31m",
        ))
        .to_string();
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
    }

    /// F-1, the other half: the classes whose message may quote a bound value stay SQLSTATE-only, with the secret planted in the
    /// message, the detail and the constraint-less shapes of the value paths (22P02 invalid text, 22023 invalid parameter, 23505
    /// the key value in the detail).
    #[test]
    fn a_planted_value_in_a_value_path_error_is_never_logged() {
        for state in ["22P02", "22023", "22003", "22021", "23505", "P0001"] {
            let e = RepoError::from(db_message(
                DatabaseErrorKind::Unknown,
                state,
                None,
                None,
                "invalid input syntax for type uuid: \"planted-secret-7\"",
            ));
            let port: vezha_application::RepoError = e.clone().into();
            let shown = format!("{e} {e:?} {port} {port:?}");
            assert!(
                !shown.contains("planted-secret"),
                "SQLSTATE {state}: {shown}"
            );
            if matches!(e, RepoError::Internal(_)) {
                assert!(shown.contains(state), "{shown}");
            }
        }
    }

    #[test]
    fn only_the_connection_failures_say_a_retry_may_help() {
        assert!(RepoError::Unavailable(Unavailable::Connect(None)).is_unavailable());
        assert!(!RepoError::Timeout.is_unavailable());
        assert!(!RepoError::UniqueViolation { constraint: None }.is_unavailable());
    }

    /// The port error: each class maps to the one a handler decides on.
    #[test]
    fn the_port_error_of_each_class() {
        use vezha_application::RepoError as Port;
        let map = |e: RepoError| Port::from(e);
        assert_eq!(
            map(RepoError::UniqueViolation {
                constraint: Some("c".into())
            }),
            Port::Conflict {
                constraint: Some("c".into())
            }
        );
        assert_eq!(
            map(RepoError::ForeignKeyViolation {
                constraint: Some("f".into())
            }),
            Port::Reference {
                constraint: Some("f".into())
            }
        );
        assert_eq!(
            map(RepoError::NotNullViolation {
                column: Some("k".into())
            }),
            Port::NotNull {
                column: Some("k".into())
            }
        );
        assert_eq!(map(RepoError::Timeout), Port::Timeout);
        assert_eq!(map(RepoError::LockNotAvailable), Port::LockNotAvailable);
        assert_eq!(
            map(RepoError::Retryable(Retryable::Deadlock)),
            Port::Retryable
        );
        assert_eq!(
            map(RepoError::Retryable(Retryable::SerializationFailure)),
            Port::Retryable
        );
        assert_eq!(
            map(RepoError::Unavailable(Unavailable::Closed)),
            Port::ConnectionLost
        );
        // S-RAW-13c: a statement nobody answered is a connection the client cut, NOT "no connection could be had" (the port's
        // `Unavailable`, which the audit write counts as a pool refusal)
        let unanswered = map(RepoError::Unavailable(Unavailable::Unanswered));
        assert_eq!(unanswered, Port::ConnectionLost);
        assert!(!unanswered.is_unavailable());
        for why in [
            Unavailable::Exhausted,
            Unavailable::HeldOff(None),
            Unavailable::Connect(Some("refused".into())),
        ] {
            assert!(
                matches!(map(RepoError::Unavailable(why)), Port::Unavailable(_)),
                "no connection is the port's Unavailable"
            );
        }
        // class 53 is the port's `Overloaded` (PG2b, PG2a QA F-3): the one the HTTP layer logs at warn
        assert_eq!(
            map(RepoError::Unavailable(Unavailable::Overloaded)),
            Port::Overloaded
        );
        assert!(map(RepoError::Unavailable(Unavailable::Overloaded)).is_unavailable());
        assert_eq!(
            map(RepoError::Internal("x".into())),
            Port::Internal("x".into())
        );
        assert!(matches!(map(RepoError::NotFound), Port::Internal(_)));
    }

    #[test]
    fn the_cause_of_a_connect_failure_is_in_the_text() {
        let e = RepoError::Unavailable(Unavailable::Connect(Some(
            "Connection refused (os error 111)".into(),
        )));
        assert!(e.to_string().contains("Connection refused"), "{e}");
        let e = RepoError::Unavailable(Unavailable::HeldOff(Some("Connection refused".into())));
        assert!(
            e.to_string().contains("held off") && e.to_string().contains("Connection refused"),
            "{e}"
        );
        assert_eq!(
            RepoError::Unavailable(Unavailable::Connect(None)).to_string(),
            "database unavailable (connect failed)"
        );
    }
}
