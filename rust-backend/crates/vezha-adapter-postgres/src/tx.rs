//! The per-transaction timeouts (the in-tree `TxOptions` / `SET LOCAL`, VEZHA-33): the SERVER enforces them, so they
//! hold even when the client future is dropped (a request that went away, a bound that ran out).
//!
//! diesel has no typed `SET LOCAL`; the DSL form is the library's declared SQL function `set_config(name, value, is_local)`
//! ([`crate::functions::set_config`], re-exported here) with
//! `is_local = true`, which is the same statement the server runs for `SET LOCAL` and ends with the transaction (the
//! spike's `statement_timeout_per_transaction_through_set_config`). No string reaches the store: the name is a bound
//! parameter, the value too.
//!
//! ```text
//! conn.transaction(async |tx| {
//!     set_local_timeouts(tx, TxOptions::default()).await?;
//!     // ... the statements of the transaction ...
//!     Ok::<_, RepoError>(())
//! }).await
//! ```

use std::time::Duration;

use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::error::RepoError;
// the ONE declaration of `set_config` is the library's (VEZHA-29 S-RAW-0f); `crate::set_config` and `crate::tx::set_config` stay the paths
// the callers and the tests use
pub use crate::functions::set_config;

/// The server-side limits of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOptions {
    /// How long a statement waits for a lock.
    pub lock_timeout: Duration,
    /// How long a statement may run.
    pub statement_timeout: Duration,
    /// How long the transaction may sit between two statements before the server ends the connection (the guard
    /// against a client that began and went away).
    pub idle_in_transaction_timeout: Duration,
}

impl Default for TxOptions {
    /// The in-tree defaults: 5 s, 15 s, 30 s.
    fn default() -> Self {
        Self {
            lock_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(15),
            idle_in_transaction_timeout: Duration::from_secs(30),
        }
    }
}

/// Milliseconds as the server's setting text. `0` means NO limit to the server, so a limit that rounds down to it is
/// one millisecond (as in `PgConfig::dial_string`).
fn millis(limit: Duration) -> String {
    limit.as_millis().max(1).to_string()
}

impl TxOptions {
    /// The `(name, value)` pairs [`set_local_timeouts`] sends, in order.
    pub fn settings(&self) -> [(&'static str, String); 3] {
        [
            ("lock_timeout", millis(self.lock_timeout)),
            ("statement_timeout", millis(self.statement_timeout)),
            (
                "idle_in_transaction_session_timeout",
                millis(self.idle_in_transaction_timeout),
            ),
        ]
    }
}

/// Sets the three timeouts for the CURRENT transaction (one statement). Call it first inside `conn.transaction(..)`: out
/// of a transaction `set_config(.., true)` has the effect of a single statement and nothing is limited afterwards.
///
/// The failure is a [`RepoError`] (QA F6: no raw driver error in a public signature); a transaction closure whose error type
/// is `RepoError` (it implements `From<diesel::result::Error>`) uses it with `?` next to its own statements.
pub async fn set_local_timeouts(
    conn: &mut AsyncPgConnection,
    options: TxOptions,
) -> Result<(), RepoError> {
    let [(n1, v1), (n2, v2), (n3, v3)] = options.settings();
    diesel::select((
        set_config(n1, v1, true),
        set_config(n2, v2, true),
        set_config(n3, v3, true),
    ))
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(RepoError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_in_tree_ones() {
        let d = TxOptions::default();
        assert_eq!(d.lock_timeout, Duration::from_secs(5));
        assert_eq!(d.statement_timeout, Duration::from_secs(15));
        assert_eq!(d.idle_in_transaction_timeout, Duration::from_secs(30));
    }

    #[test]
    fn the_settings_are_milliseconds_in_the_order_the_in_tree_set_local_sent_them() {
        let s = TxOptions::default().settings();
        assert_eq!(s[0], ("lock_timeout", "5000".to_string()));
        assert_eq!(s[1], ("statement_timeout", "15000".to_string()));
        assert_eq!(
            s[2],
            ("idle_in_transaction_session_timeout", "30000".to_string())
        );
    }

    #[test]
    fn a_limit_below_a_millisecond_is_never_zero() {
        // zero is "no limit" to the server
        let o = TxOptions {
            lock_timeout: Duration::ZERO,
            statement_timeout: Duration::from_micros(5),
            idle_in_transaction_timeout: Duration::from_millis(1),
        };
        for (_, v) in o.settings() {
            assert_eq!(v, "1");
        }
    }
}
