//! What a pool's connections were ASKED to do, counted by the application itself (VEZHA-35 PG2c-8, F-7 of the PG2c-7 QA).
//!
//! The database-tier test of the channel list used to ask the DATABASE what a request cost (`xact_commit + xact_rollback` of
//! `pg_stat_database`, a counter the server feeds from every backend at most once a second, for every client of the database): an
//! estimator, which needed pauses to read at all, tolerated a transaction of noise (so a regression of two was a false green under load)
//! and went red when anything else wrote to the test database. The question the test asks is a question about the APPLICATION, so the
//! application answers it: every connection of a pool carries a diesel [`Instrumentation`] that counts, on this pool's own
//! [`PoolActivity`], the statements the connection started and the top-level transactions it began, committed and rolled back. A test
//! reads the counters of the pool it cares about before and after a request and compares exact numbers; nothing is shared with another
//! pool, another test or the process, and no clock is read.
//!
//! The counters are a few relaxed atomic increments per statement and per transaction. They are always on (a pool that is observed is
//! the pool that runs in production), cheap, and hold no text: the statement text is never read, only its occurrence.
//!
//! What is counted:
//!
//! * `statements`: every statement the connection STARTS through diesel (queries, `batch_execute`, the `BEGIN` / `COMMIT` /
//!   `ROLLBACK` the transaction manager sends, and the `SELECT 1` of the pool's own recycle check of an idle connection). A read per
//!   channel in a list is a statement per channel: this is the number that exposes an N+1.
//! * `begun`, `committed`, `rolled_back`: the TOP-LEVEL transactions (depth 1: a savepoint is not a transaction of the database) that the
//!   connection began, committed and rolled back. A transaction that is dropped without either (a cancelled future) is `begun` and
//!   neither of the others, which is what a reader of the three numbers wants to see.
//!
//! **`committed` and `rolled_back` count the `COMMIT` and `ROLLBACK` statements the application SENT, not the ones the server accepted**
//! (VEZHA-35 PG2c-9, F-4 of the PG2c-8 QA): diesel-async reports the event BEFORE it runs the SQL and reports nothing when the SQL
//! fails or succeeds, so a `COMMIT` the server refuses (a deferred constraint, a serialization failure at the commit) is still
//! `committed` (and the transaction the server rolled back is not `rolled_back`). Counting the successes would need a second hook the
//! driver does not have; the numbers stay what they are, are pinned that way (`qa_pg2c8_committed_counts_the_commits_sent_not_the_commits_that_succeeded`)
//! and are right for what they are used for: comparing what two requests ASK of the database.
//!
//! **Several pools, one set of counters.** [`PgConfig::with_activity`](crate::PgConfig::with_activity) takes an `Arc`, so a caller may give
//! the SAME [`PoolActivity`] to any number of pools (the test of the channel list gives one to all four repositories' pools): the counters
//! then hold the SUM over the pools, which is the cost of a request to the database whichever pool it used.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use diesel::connection::{Instrumentation, InstrumentationEvent};

/// A snapshot of [`PoolActivity`]: plain numbers, comparable and subtractable ([`ActivityCounts::since`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActivityCounts {
    /// Statements started by the connections of the pool (see the module doc for what is one).
    pub statements: u64,
    /// Top-level transactions begun.
    pub begun: u64,
    /// Top-level transactions committed.
    pub committed: u64,
    /// Top-level transactions rolled back.
    pub rolled_back: u64,
}

impl ActivityCounts {
    /// What happened between `earlier` and `self` (both read from the same [`PoolActivity`]; the counters only grow).
    #[must_use]
    pub fn since(self, earlier: ActivityCounts) -> ActivityCounts {
        ActivityCounts {
            statements: self.statements - earlier.statements,
            begun: self.begun - earlier.begun,
            committed: self.committed - earlier.committed,
            rolled_back: self.rolled_back - earlier.rolled_back,
        }
    }
}

/// The counters of a pool, shared by all its connections. Cheap to share (`Arc`); a pool makes its own, and a caller that wants to read
/// the counters of a pool it does not build itself hands one in ([`PgConfig::with_activity`](crate::PgConfig::with_activity)); the same
/// set handed to several pools holds their sum (see the module doc: `committed` counts the COMMITs sent, not the ones that succeeded).
#[derive(Debug, Default)]
pub struct PoolActivity {
    statements: AtomicU64,
    begun: AtomicU64,
    committed: AtomicU64,
    rolled_back: AtomicU64,
}

impl PoolActivity {
    /// A fresh set of counters, all zero.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The numbers now.
    pub fn counts(&self) -> ActivityCounts {
        ActivityCounts {
            statements: self.statements.load(Ordering::Relaxed),
            begun: self.begun.load(Ordering::Relaxed),
            committed: self.committed.load(Ordering::Relaxed),
            rolled_back: self.rolled_back.load(Ordering::Relaxed),
        }
    }

    /// The instrumentation to put on a connection of this pool.
    pub(crate) fn instrumentation(self: &Arc<Self>) -> impl Instrumentation + use<> {
        Counting(self.clone())
    }

    fn record(&self, event: &InstrumentationEvent<'_>) {
        match event {
            InstrumentationEvent::StartQuery { .. } => {
                self.statements.fetch_add(1, Ordering::Relaxed);
            }
            InstrumentationEvent::BeginTransaction { depth, .. } if depth.get() == 1 => {
                self.begun.fetch_add(1, Ordering::Relaxed);
            }
            InstrumentationEvent::CommitTransaction { depth, .. } if depth.get() == 1 => {
                self.committed.fetch_add(1, Ordering::Relaxed);
            }
            InstrumentationEvent::RollbackTransaction { depth, .. } if depth.get() == 1 => {
                self.rolled_back.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

/// The diesel instrumentation of one connection: it counts on the pool's [`PoolActivity`].
struct Counting(Arc<PoolActivity>);

impl Instrumentation for Counting {
    fn on_connection_event(&mut self, event: InstrumentationEvent<'_>) {
        self.0.record(&event);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn depth(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("a depth")
    }

    #[test]
    fn only_top_level_transactions_are_transactions_and_every_statement_is_one() {
        let activity = PoolActivity::new();
        let mut counting = activity.instrumentation();
        counting.on_connection_event(InstrumentationEvent::begin_transaction(depth(1)));
        counting.on_connection_event(InstrumentationEvent::begin_transaction(depth(2)));
        counting.on_connection_event(InstrumentationEvent::rollback_transaction(depth(2)));
        counting.on_connection_event(InstrumentationEvent::commit_transaction(depth(1)));
        counting.on_connection_event(InstrumentationEvent::begin_transaction(depth(1)));
        counting.on_connection_event(InstrumentationEvent::rollback_transaction(depth(1)));
        counting.on_connection_event(InstrumentationEvent::begin_transaction(depth(1)));
        assert_eq!(
            activity.counts(),
            ActivityCounts {
                statements: 0,
                begun: 3,
                committed: 1,
                rolled_back: 1,
            },
            "a savepoint is not a transaction; a transaction nobody ended is begun and neither"
        );
    }

    #[test]
    fn counts_are_per_pool_and_a_difference_is_exact() {
        let (a, b) = (PoolActivity::new(), PoolActivity::new());
        let mut on_a = a.instrumentation();
        let mut on_b = b.instrumentation();
        let before = a.counts();
        on_a.on_connection_event(InstrumentationEvent::begin_transaction(depth(1)));
        on_a.on_connection_event(InstrumentationEvent::commit_transaction(depth(1)));
        for _ in 0..3 {
            on_b.on_connection_event(InstrumentationEvent::begin_transaction(depth(1)));
        }
        let spent = a.counts().since(before);
        assert_eq!((spent.begun, spent.committed, spent.rolled_back), (1, 1, 0));
        assert_eq!(b.counts().begun, 3, "another pool's counters are its own");
        assert_eq!(a.counts().begun, 1);
    }
}
