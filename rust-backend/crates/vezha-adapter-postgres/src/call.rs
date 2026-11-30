//! What every repository of this crate does around its statements (VEZHA-35 PG1, shared by the second repository at PG2a): take a
//! connection of the standard caller class from the pool, and end the call by throwing away a connection the error says is
//! unusable and handing the error to the caller as the port's.

use vezha_application::RepoError as PortError;

use crate::error::RepoError;
use crate::gate::CallerClass;
use crate::pool::{PgPool, PooledConn};

/// A connection for a standard caller (verified when handed out: PG1 decision F3, see TESTING.md), refused as the port's error.
pub(crate) async fn checkout(pool: &PgPool) -> Result<PooledConn, PortError> {
    pool.get_as(CallerClass::Standard)
        .await
        .map_err(PortError::from)
}

/// Ends a call: a connection that the error says is unusable (closed, an aborted transaction) is thrown away, not given back
/// to the pool; the error leaves as the port's.
pub(crate) fn finish<T>(
    mut conn: PooledConn,
    result: Result<T, RepoError>,
) -> Result<T, PortError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            if error.condemns_the_connection() {
                conn.condemn();
            }
            Err(error.into())
        }
    }
}
