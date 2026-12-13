//! The start-up WARN for the connection bounds an operator's connection string switches off (VEZHA-35 PG2c-8, F-4 of the PG2c-7 QA and the
//! owner recommendation of that record).
//!
//! The pools set bounds of their own on every connection: the SERVER's dead-client detection (`tcp_keepalives_idle`,
//! `tcp_keepalives_interval`, `tcp_keepalives_count`, `tcp_user_timeout`) and, for the repositories' pools, the statement and lock bounds,
//! all in the startup `options`; and the CLIENT's kernel guard (`tcp_user_timeout` and the keepalive keys). A connection string that sets
//! `options` itself keeps its own whole set (a second `options` would leave the winner to the driver), and one that sets a kernel key to
//! zero keeps the zero. Both have always been accepted so that a start that worked before the bounds existed still works; until PG2c-8 the
//! only trace was a line about the statement and lock bounds of each of the four repositories' pools, and nothing at all about the
//! dead-client detection: a black hole then left orphan backends for hours (the PG2c-6 QA, F-4) and nobody was told why.
//!
//! This module only SAYS it: one `warn` line per pool kind per interval (the keyed gate of the domain crate, so a restart loop or a second
//! call cannot repeat it), naming the settings and the cause. The line holds setting names and causes and **nothing of the connection
//! string**: no URL, no host, no user, no password, no value (a password may sit in any part of it). What it asks of the operator is in
//! `rust-backend/TESTING.md`, `## VEZHA-35 PG2c-8` (put the same settings in the server's own configuration, which is the better place).

use std::time::{Duration, Instant};

use tracing::warn;
use vezha_adapter_postgres::DisabledBound;

use crate::log_gate::KeyedGate;

/// One line per pool kind and set of settings per this long. An hour: the line is about a deployment's configuration, which a process
/// does not change, so a repeat in the same process would be noise; it is not "never" so that a log that was rotated still gets it back.
pub(crate) const WARNING_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// At most this many (pool kind, settings) pairs are remembered: there are two kinds and a handful of sets in any process.
pub(crate) const KEYS: usize = 16;

/// The gate of a pool kind and its set of disabled settings (the key holds names only: nothing of the string).
///
/// The pool kind is a text since PG2c-9 (F-2 of the PG2c-8 QA): the in-tree pools are named by their label (`in-tree metrics pool`,
/// `in-tree alert-business pool`, ...), the repositories' pools together are one kind.
pub(crate) type BoundsGate = KeyedGate<(String, String)>;

/// The process's own gate: the production call sites use this one, the tests build theirs.
pub(crate) static PROCESS_GATE: BoundsGate = KeyedGate::new(WARNING_INTERVAL, KEYS);

/// What the line says about `bounds`: the settings in order, each with its side and cause. Names and fixed words only.
pub(crate) fn describe(bounds: &[DisabledBound]) -> String {
    bounds
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Writes the WARN for `bounds` of the pool kind `pool` unless there is nothing to say or the same line was written inside the interval
/// of `gate`. Returns whether a line was written. `now` is the caller's clock (a test moves it).
pub(crate) fn warn_disabled_bounds(
    gate: &BoundsGate,
    now: Instant,
    pool: &str,
    bounds: &[DisabledBound],
) -> bool {
    if bounds.is_empty() {
        return false;
    }
    let described = describe(bounds);
    let Some(held_back) = gate.due((pool.to_string(), described.clone()), now) else {
        return false;
    };
    // VEZHA-29 S-RAW-2c: the plan cache mode is a setting of the same kind with another consequence, which the line says in its own words
    // (the line of every other set of settings is the one it always was)
    let plan_note = if bounds.iter().any(|b| b.name == "plan_cache_mode") {
        ". plan_cache_mode: without `force_custom_plan` PostgreSQL may plan a prepared statement GENERICALLY from its sixth execution on a \
         connection, and a read of a large table with a list of ids can then take seconds instead of milliseconds; put \
         `-c plan_cache_mode=force_custom_plan` in the `options` of the connection string, or set it for the role or the database \
         (`ALTER ROLE .. SET plan_cache_mode = force_custom_plan`) (rust-backend/TESTING.md, `VEZHA-29 S-RAW-2c`)."
    } else {
        ""
    };
    warn!(
        pool,
        held_back,
        disabled = bounds.len(),
        "the database connection string disables {} connection bound(s) the {pool} would set on every connection: {described}. The pool \
         starts and runs WITHOUT them (a black hole in the network can leave connections or backends hanging for much longer); set the \
         dead-client detection in the server's own configuration, or remove the `options` parameter / the zero values from the connection \
         string (rust-backend/TESTING.md, `VEZHA-35 PG2c-8`){plan_note}",
        bounds.len(),
    );
    true
}
