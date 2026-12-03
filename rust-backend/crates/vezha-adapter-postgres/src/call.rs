//! What every repository of this crate does around its statements (VEZHA-35 PG1, shared by the second repository at PG2a): take a
//! connection of the standard caller class from the pool, and end the call by throwing away a connection the error says is
//! unusable and handing the error to the caller as the port's.
//!
//! A call that is DROPPED before it ends (the HTTP client went away, a proxy gave up, a bound of the caller fired) never reaches
//! [`finish`]: the connection it holds may be in the middle of a transaction (`BEGIN` sent, no `COMMIT` or `ROLLBACK`). It must
//! not go back to the pool in that state (the next caller would find its tables locked, the server would keep the transaction until
//! `idle_in_transaction_session_timeout`, 30 s), so [`checkout`] hands the connection out CONDEMNED and only [`finish`] lets it live.

use vezha_application::RepoError as PortError;

use crate::error::RepoError;
use crate::pool::{PgPool, PooledConn};

/// A connection for a standard caller (a session tick inside `as_session_tick`: the ambient class), verified when handed out
/// (PG1 decision F3, see TESTING.md), refused as the port's error.
/// It is condemned until [`finish`] ends the call: a call dropped half way closes the connection instead of returning it to the
/// pool with a transaction open (PG2a QA F-2).
pub(crate) async fn checkout(pool: &PgPool) -> Result<PooledConn, PortError> {
    let mut conn = pool
        .get_as(crate::gate::ambient_class())
        .await
        .map_err(PortError::from)?;
    conn.condemn();
    Ok(conn)
}

/// Ends a call: a connection that the error says is unusable (closed, an aborted transaction) is thrown away, not given back
/// to the pool; any other connection is given back (its transaction, if there was one, ended with the call); the error leaves as
/// the port's.
pub(crate) fn finish<T>(
    mut conn: PooledConn,
    result: Result<T, RepoError>,
) -> Result<T, PortError> {
    match result {
        Ok(value) => {
            conn.absolve();
            Ok(value)
        }
        Err(error) => {
            if !error.condemns_the_connection() {
                conn.absolve();
            }
            Err(error.into())
        }
    }
}
