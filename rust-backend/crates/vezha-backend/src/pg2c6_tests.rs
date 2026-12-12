//! VEZHA-35 PG2c-6, plain tier: the deadlines of the pools and the kernel-level guard read as ONE ordered ladder (F-2 of the PG2c-5 QA:
//! the guard moved to `tcp_user_timeout` 30 s, and the record said "a hole shorter than 10 s changes nothing", which was false for the old
//! numbers), and the in-tree pool's guard read like the adapter's. Nothing here sleeps: every statement is about a constant, so a number
//! can only be changed on purpose.
//!
//! The measurements the ladder rests on (a real kernel black hole) are `pg2c5_netfault_tests`, `vezha-adapter-postgres/tests/real_netfault.rs`
//! and `qa_real_netfault.rs`; their table is in `## VEZHA-35 PG2c-6` of rust-backend/TESTING.md.

use std::time::Duration;

use vezha_adapter_postgres::SocketGuard;
use vezha_adapter_postgres::config::{
    DEFAULT_ACQUIRE_TIMEOUT, DEFAULT_CONNECT_TIMEOUT, DEFAULT_RECYCLE_TIMEOUT,
};

use crate::bootstrap::config::{
    ACCOUNT_RECONNECT_BACKOFF, DIRECTORY_ACQUIRE_TIMEOUT, DIRECTORY_LOCK_TIMEOUT,
    REPOSITORY_STATEMENT_TIMEOUT,
};
use crate::http::ws_session::SESSION_TICK_TIMEOUT;

/// The ladder, from the shortest bound to the longest, with the reason for each step:
///
/// 1. the idle check of a pooled connection (1 s): a stalled one is replaced, not waited for;
/// 2. the server-side `lock_timeout` of the directory pool (2 s): a read behind a lock ends in seconds;
/// 3. the directory pool's acquire bound (3 s): a caller queued behind a wave of lock waits is not refused at the very instant it ends
///    (above 2), and the `Retry-After` of the 503 it gets is 5 s, never earlier than a hold-off of the pool (3 s; 1 s for the account);
/// 4. the in-tree acquire bound (5 s);
/// 5. the connect bound (10 s) and the session tick's bound (10 s): a connect into a hole ends here, with an error and a hold-off;
/// 6. the repositories' `statement_timeout` (15 s): server-side, it cannot fire when the packets never arrive;
/// 7. the kernel's `tcp_user_timeout` (30 s): in a hole this is what ends a statement, and the keepalive closes a silent connection at
///    the same time (about 30 s after the last packet that arrived), so nothing waits for the kernel's own 15 minutes.
///
/// A caller with a deadline (every request goes through the acquire bound; the tick through its own 10 s) does not wait for step 7:
/// dropping the call closes the connection (`checkout` condemns it, `no_condemn` is a plant of the PG2c-5 record). What waits for it
/// is a statement without a deadline of its own, and the place it holds, which is why 30 s is the LONGEST step and not the shortest.
#[test]
fn the_pool_deadlines_and_the_kernel_guard_are_one_ordered_ladder() {
    let guard = SocketGuard::production();
    let ladder = [
        ("the idle check", DEFAULT_RECYCLE_TIMEOUT),
        ("the directory lock_timeout", DIRECTORY_LOCK_TIMEOUT),
        ("the directory acquire bound", DIRECTORY_ACQUIRE_TIMEOUT),
        ("the default acquire bound", DEFAULT_ACQUIRE_TIMEOUT),
        ("the connect bound", DEFAULT_CONNECT_TIMEOUT),
        (
            "the repositories' statement_timeout",
            REPOSITORY_STATEMENT_TIMEOUT,
        ),
        ("tcp_user_timeout", guard.tcp_user_timeout),
    ];
    for pair in ladder.windows(2) {
        assert!(
            pair[0].1 < pair[1].1,
            "{} ({:?}) must be shorter than {} ({:?})",
            pair[0].0,
            pair[0].1,
            pair[1].0,
            pair[1].1
        );
    }
    // the exact figures of the ladder, so that a change is made on purpose and here
    assert_eq!(
        ladder.map(|(_, d)| d.as_millis()),
        [1_000, 2_000, 3_000, 5_000, 10_000, 15_000, 30_000]
    );
    assert_eq!(SESSION_TICK_TIMEOUT, DEFAULT_CONNECT_TIMEOUT);
    // the kernel does not end a statement of a healthy network that merely takes long: the guard is above the statement bound by a
    // whole bound, and the keepalive finds a silent connection no later than the user timeout
    assert!(guard.tcp_user_timeout >= REPOSITORY_STATEMENT_TIMEOUT * 2);
    let (probes, silence) = guard.probes_and_silence_before_close();
    assert_eq!(
        silence, guard.tcp_user_timeout,
        "the probes and the user timeout end a hole together"
    );
    assert!(
        probes >= 3,
        "{probes} probes: a hole must be able to swallow three of them in a row before the connection is closed"
    );
}

/// The hints and hold-offs against the guard: a client told to come back after `Retry-After` (5 s) meets a pool that may try again (the
/// hold-offs are 3 s and 1 s), and the connect that a pool attempts into a hole is cut by the connect bound long before the kernel's
/// 30 s, so a hole of the database costs one attempt per hold-off and never one per request.
#[test]
fn a_connect_into_a_hole_is_cut_far_below_the_kernel_bound_and_the_hint_is_above_every_hold_off() {
    let guard = SocketGuard::production();
    assert!(DEFAULT_CONNECT_TIMEOUT * 3 <= guard.tcp_user_timeout);
    let hint = Duration::from_secs(5);
    assert!(hint >= vezha_adapter_postgres::config::DEFAULT_RECONNECT_BACKOFF);
    assert!(hint >= ACCOUNT_RECONNECT_BACKOFF);
    // the hint is longer than the time a refused request itself waited (the acquire bound) so a retrying client is spread out, not
    // synchronised with the refusals
    assert!(hint > DIRECTORY_ACQUIRE_TIMEOUT);
}
