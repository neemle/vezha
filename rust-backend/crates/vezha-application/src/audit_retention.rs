//! The audit retention port (VEZHA-29 S-RAW-13): what the retention worker of the backend (`audit_retention.rs`: the settings, the
//! bounds of a run, the loop with its pause and cap, the counters and the one log line) asks of the store, as use cases. Before this
//! slice the worker held four statements and opened its own `tokio_postgres` connection; the adapter is `vezha-adapter-postgres`
//! (`PgAuditRetention`, typed diesel DSL), the in-memory double is [`crate::testing::InMemoryAuditRetention`], and the contract suite
//! [`crate::testing::port_contract_audit_retention`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, DESTRUCTIVE: the rows are evidence, so every rule below errs on the side
//! of keeping a row. No method turns a failure into a fact: a failed count is an `Err` (the backend then does not delete without its
//! report), a failed batch is an `Err` carrying the cause and what the batch did before it failed is NOT assumed to have happened (a
//! batch is one unit: its rows go or none do).
//!
//! * A run has a SESSION OF ITS OWN ([`AuditRetention::open_run`]): a connection opened for the run and dropped at its end, never one of a
//!   shared pool (a delete batch on a shared connection would queue every request behind it), with the bounds the DATABASE enforces
//!   (`statement_timeout`, `lock_timeout`) set before anything else is sent. A run that fails is not reused.
//! * The cutoff is the DATABASE's clock (`now()` of the statement) minus `days` calendar days, so replicas agree.
//! * TWO classes of rows ([`RowClass`]): the ORDINARY rows (action not starting with `Mcp`) go after the global days, the `Mcp` rows after
//!   the LONGER of the global days and [`MCP_RETENTION_DAYS`]. The classes are separate statements so that a partial index on the
//!   ordinary predicate can serve the one that scans most.
//! * [`RetentionRun::delete_batch`] removes at most `limit` of the OLDEST due rows of one class, by `created_at`, and answers how many it
//!   removed (fewer than `limit`: nothing more of the class is due). The rows are taken `FOR UPDATE SKIP LOCKED`, so two replicas running
//!   the worker take other rows or none, a row is deleted once and a row another transaction holds is skipped, not waited for. The batch is
//!   ONE unit of work (the selection and the delete commit together): a batch never deletes more than `limit` rows and never a row that
//!   is not due.
//! * [`RetentionRun::count_due`] counts what a retention of `days` makes due WITHOUT scanning more than [`DUE_COUNT_LIMIT`] + 1 rows of
//!   a class: the rows (a class that has more is counted as `DUE_COUNT_LIMIT + 1`, the sum of the two classes can be twice that) and the
//!   oldest `created_at` as the store prints it.
//!
//! The caller refuses `days == 0` itself and never sends it (0 would mean "everything older than now"): the port assumes `1..=36500`.

use std::time::Duration;

use async_trait::async_trait;

/// The retention of the rows whose action starts with `Mcp` (VEZHA-25 A3, decision Q8): 180 days, apart from the global setting. A global
/// setting LONGER than this keeps them as long as everything else (a row is deleted only when it is older than BOTH cutoffs).
pub const MCP_RETENTION_DAYS: u32 = 180;

/// How many due rows the report counts exactly per class; more is reported as "over" this.
pub const DUE_COUNT_LIMIT: i64 = 1_000_000;

/// The two classes of rows a run deletes, in the order a run sends them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowClass {
    /// Every action that does not start with `Mcp`, after the global days.
    Ordinary,
    /// Every action that starts with `Mcp`, after the longer of the global days and [`MCP_RETENTION_DAYS`].
    Mcp,
}

impl RowClass {
    /// The days a row of this class is kept when the global setting is `days`.
    pub fn keep_days(self, days: i32) -> i32 {
        match self {
            RowClass::Ordinary => days,
            RowClass::Mcp => days.max(i32::try_from(MCP_RETENTION_DAYS).unwrap_or(i32::MAX)),
        }
    }
}

/// The bounds of a run's session, enforced by the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunBounds {
    /// `statement_timeout` of the session (never zero: zero means "no bound" to the server, so a smaller value is one millisecond).
    pub statement_timeout: Duration,
    /// `lock_timeout` of the session (same rule).
    pub lock_timeout: Duration,
    /// How long opening the session may take.
    pub connect_limit: Duration,
}

/// The rows a retention of `days` makes due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    /// How many (a class over the limit counts [`DUE_COUNT_LIMIT`] + 1).
    pub rows: i64,
    /// The oldest `created_at` of them, as the store prints a `timestamptz`.
    pub oldest: Option<String>,
}

/// The store side of the retention worker.
#[async_trait]
pub trait AuditRetention: Send + Sync {
    /// Opens the session of ONE run with `bounds` set before anything else. `Err` carries the cause for the log (never a connection string).
    async fn open_run(&self, bounds: RunBounds) -> Result<Box<dyn RetentionRun>, String>;
}

/// The session of one run (see the module comment). Not shared: `&mut self`.
#[async_trait]
pub trait RetentionRun: Send {
    /// What a retention of `days` makes due; `Err` carries the cause for the log.
    async fn count_due(&mut self, days: i32) -> Result<Due, String>;

    /// One batch of one class (at most `limit` rows, `limit >= 1`); how many rows went. `Err` carries the cause for the log.
    async fn delete_batch(&mut self, class: RowClass, days: i32, limit: i64)
    -> Result<u64, String>;

    /// The `(statement_timeout, lock_timeout)` this session runs under, as the server prints them (`300ms`, `5s`, `1min`): what the
    /// database will enforce on the next statement, which is the one fact of a run's bounds that is not the caller's own word.
    async fn bounds(&mut self) -> Result<(String, String), String>;

    /// The `plan_cache_mode` this session plans its statements under, as the server prints it (VEZHA-29 S-RAW-13b, QF-4 of the S-RAW-13
    /// QA). The contract is `force_custom_plan`: every batch is planned with its own values, because the ordinary batch uses the owner's
    /// partial index only when the planner can prove its predicate from constants (a generic plan scans the whole `created_at` index
    /// past every retained `Mcp` row: 285 ms a batch against 15 ms). A store that has no planner (the in-memory double) cannot say and
    /// answers `Err` (the default); the property is asserted on the real adapter by its own tests, not by the shared contract.
    async fn plan_cache_mode(&mut self) -> Result<String, String> {
        Err("this session does not report its plan cache mode".to_string())
    }
}
