//! The audit log port (VEZHA-29 S-RAW-13): the ONE write path of the typed-line, remote-action and session audit rows
//! (`write_audit_log` of the backend: the OTP mints, every remote action on a server, the terminal's own rows) and the cluster audit
//! read (`GET /clusters/{id}/audit`). Before this slice both lived in `http/audit.rs` as three statements on a `tokio_postgres::Client`;
//! the adapter is `vezha-adapter-postgres` (`PgAuditLog`, on the typed diesel DSL), the in-memory double is
//! [`crate::testing::InMemoryAuditLog`], and the contract suite [`crate::testing::port_contract_audit_log`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative, and a SECURITY control. The audit pipeline is part of the evidence a
//! customer is shown, so no method here turns a failure into a fact:
//!
//! * [`AuditLog::append`] answers `Ok` only when the row IS stored, exactly once. A refusal (the database is unreachable, the cluster
//!   is gone, the metadata is not JSON) is an `Err` and NOTHING is stored: no half row, and no row stored behind an `Err`. What a
//!   CALLER does with the `Err` is its own policy, and every caller of the platform today keeps the policy it always had: the action
//!   the user asked for is NOT failed by a lost row, the loss is COUNTED and logged at ERROR (`record_audit_write_failure` of the
//!   backend, the gauge `audit_write_failures`) so that a gap in the trail is visible and never silent. The port does not retry and
//!   does not queue: a retry would be a second row if the first answer was only lost on the way back, which is why the caller decides.
//! * Time is the DATABASE clock: `created_at` is the column's default (`now()` of the statement), never a value the application
//!   sends, so two replicas order their rows by one clock. [`AuditPage::items`] are the newest first by `created_at`; rows of the same
//!   instant come in the store's own order (the statement never had a tie-break, and none is invented here).
//! * [`AuditLog::page`] reads ONE cluster's rows. `from` and `to` are INCLUSIVE; a missing bound is no bound. `total` counts every row
//!   of the cluster inside the window, not the page. The actor's e-mail is the one of the account that wrote the row (`None` when the
//!   account is gone or the row's actor is no account: an MCP token's row carries the minting user's id).
//!
//! | method | the fact or the change | before (`http/audit.rs`) |
//! |---|---|---|
//! | [`AuditLog::append`] | one row, the database's clock, `actor_type` the column's default (`User`) | `exec_audit_insert` (`INSERT INTO audit_log .. gen_random_uuid() .. CASE WHEN $6::TEXT IS NOT NULL THEN $6::TEXT::JSONB ..`) |
//! | [`AuditLog::page`] | the count of the window and one page of it, with the age of every row by the store's clock | the `COUNT(*)` and the `SELECT .. LEFT JOIN app_users .. ORDER BY created_at DESC LIMIT/OFFSET` of `get_audit_by_cluster`, behind a `to_regclass` check |

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;

use crate::repo::RepoError;

/// One audit row to write. The actor is an account (`actor_type` is the column's default, `User`); the metadata is JSON TEXT (or none),
/// parsed by the store: text that is not JSON is refused as [`RepoError::Internal`] and writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// The cluster the row belongs to (a foreign key: a cluster that is not there refuses the row, [`RepoError::Reference`]).
    pub cluster_id: Uuid,
    /// The account that acted.
    pub actor_id: Uuid,
    /// The action, e.g. `TerminalOpen`.
    pub action: String,
    /// The kind of thing acted on, e.g. `Server`.
    pub resource_type: String,
    /// What was acted on, when it has an id.
    pub resource_id: Option<Uuid>,
    /// The detail as JSON text (never the content of a typed command line beyond what the caller already decided to store).
    pub metadata_json: Option<String>,
    /// The client address as the caller determined it.
    pub ip: Option<String>,
}

/// The window of a read: both ends inclusive, a missing end is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditWindow {
    /// `created_at >= from`.
    pub from: Option<Timestamp>,
    /// `created_at <= to`.
    pub to: Option<Timestamp>,
}

/// One row of a page, with what the API shows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    /// The row's id.
    pub id: Uuid,
    /// `User`, `McpToken`, ..: as stored.
    pub actor_type: String,
    /// The actor's id as stored.
    pub actor_id: Uuid,
    /// The action.
    pub action: String,
    /// The kind of thing acted on.
    pub resource_type: String,
    /// What was acted on.
    pub resource_id: Option<Uuid>,
    /// The metadata as the store prints it (`metadata::TEXT`), `{}` for a row with none.
    pub metadata_text: String,
    /// The client address.
    pub ip: Option<String>,
    /// When the store wrote the row.
    pub created_at: Timestamp,
    /// Seconds from `created_at` to the store's now, rounded to the nearest second (halves away from zero, negative for a row from the
    /// future): `EXTRACT(EPOCH FROM (now() - created_at))::BIGINT`.
    pub age_secs: i64,
    /// The e-mail of the account `actor_id` names, when there is one.
    pub actor_email: Option<String>,
}

/// A page of a cluster's audit rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditPage {
    /// Every row of the cluster inside the window (not the page).
    pub total: i64,
    /// The rows of the page, newest first.
    pub items: Vec<AuditRecord>,
}

/// Which step of [`AuditLog::page`] failed, so the route can say what it always said for that step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageStep {
    /// The audit read is busy (VEZHA-29 S-RAW-13d, QC-F5 of the S-RAW-13c QA): every place the store gives to a page at a time was taken
    /// for the whole wait a reader may make, so the page was not started: no connection was taken and no statement ran. The reader
    /// retries. Told apart from [`PageStep::Connect`], where the DATABASE gave no connection, because the two mean different things to a
    /// client and to an alert (an outage of the database against a reader that asks for more than one page at a time).
    Busy,
    /// No connection could be had: no statement ran.
    Connect,
    /// The check that the audit table exists.
    Exists,
    /// The count of the window.
    Count,
    /// The rows of the page.
    Rows,
}

/// A failed [`AuditLog::page`]: the step and the port's error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageError {
    /// What was being done.
    pub step: PageStep,
    /// Why it failed.
    pub error: RepoError,
}

impl std::fmt::Display for PageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the audit page failed at {:?}: {}",
            self.step, self.error
        )
    }
}

impl std::error::Error for PageError {}

/// The audit log of the platform (see the module comment).
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Stores `entry`: exactly one row on `Ok`, nothing on `Err`.
    async fn append(&self, entry: &AuditEntry) -> Result<(), RepoError>;

    /// The count of `cluster_id`'s rows inside `window` and the rows `offset .. offset + limit` of them, newest first. A store that has
    /// no audit table at all answers an empty page (`total` 0), as the route always did.
    async fn page(
        &self,
        cluster_id: Uuid,
        window: &AuditWindow,
        limit: i64,
        offset: i64,
    ) -> Result<AuditPage, PageError>;
}

/// The age of a row as the store prints it: `EXTRACT(EPOCH FROM (now() - created_at))::BIGINT`, i.e. the difference in microseconds
/// rounded to the nearest second, halves away from zero (what `numeric` does when it is cast to `bigint`).
pub fn age_secs_between(now_micros: i128, created_micros: i128) -> i64 {
    let diff = now_micros - created_micros;
    let half = 500_000_i128;
    let rounded = if diff >= 0 {
        (diff + half) / 1_000_000
    } else {
        (diff - half) / 1_000_000
    };
    i64::try_from(rounded).unwrap_or(if rounded < 0 { i64::MIN } else { i64::MAX })
}
