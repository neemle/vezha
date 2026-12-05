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

/// VEZHA-35 PG2c-5 (the plant `a_condemn` of the PG2c-4 QA): the one rule of `checkout` and `finish`, asserted DIRECTLY on a real server
/// instead of through the consequences that the other guards of the pool (the `Verified` recycle, diesel-async's own check of a
/// transaction left open) also produce. A fake endpoint cannot do it: the driver's connect runs its setup statements, which a silent
/// endpoint swallows, so no plain test ever holds a handed-out connection.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PgConfig;
    use crate::error::Unavailable;

    fn pool_of_one() -> PgPool {
        let url = std::env::var("VEZHA_TEST_DATABASE_URL").expect(
            "VEZHA_TEST_DATABASE_URL (the disposable Postgres, rust-backend/TESTING.md section 2)",
        );
        PgPool::build(&PgConfig::new(&url, 1).expect("a usable connection string"))
            .expect("the pool")
    }

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn checkout_condemns_until_finish_and_a_dropped_call_leaves_nothing_in_the_pool() {
        let pool = pool_of_one();
        // a call that is DROPPED half way (the caller's bound ran out, the client went away) never reaches `finish`: the connection is
        // closed with it, not returned, and holds no place of the pool
        let conn = checkout(&pool).await.expect("a connection");
        assert!(
            conn.is_condemned(),
            "checkout hands the connection out condemned"
        );
        drop(conn);
        assert_eq!(
            pool.stats().size,
            0,
            "a call dropped before finish closed its connection"
        );
        // a call that ends gives it back, with a value or with an error the connection survives
        let conn = checkout(&pool).await.expect("a connection");
        assert_eq!(finish(conn, Ok::<u8, RepoError>(7)).expect("the value"), 7);
        assert_eq!(pool.stats().size, 1, "finish(Ok) gives the connection back");
        let conn = checkout(&pool).await.expect("a connection");
        assert!(finish::<()>(conn, Err(RepoError::NotFound)).is_err());
        assert_eq!(
            pool.stats().size,
            1,
            "an error the connection survives gives it back"
        );
        // an error that says the connection is gone throws it away
        let conn = checkout(&pool).await.expect("a connection");
        assert!(finish::<()>(conn, Err(RepoError::Unavailable(Unavailable::Closed))).is_err());
        assert_eq!(
            pool.stats().size,
            0,
            "a connection the error condemns is closed"
        );
    }
}
