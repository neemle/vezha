//! The licences port (VEZHA-29 S-RAW-11): the lifecycle of a licence and its assignments to servers, behind ONE port. Before this slice
//! the statements were sixteen literals in `http/licences.rs` and four in the cancel route of `http/platform_admin_ops.rs`, each unit on a
//! connection of the in-tree pool; the adapter is `vezha-adapter-postgres` (`PgLicences`, the typed diesel DSL), the in-memory double is
//! [`crate::testing::InMemoryLicences`], and the contract suite [`crate::testing::port_contract_licences`] runs against both.
//!
//! Classification (rulebook 201.1): Persistence, authoritative. A licence decides what a server may do, so a failed call is an error the
//! caller answers, never an answer of "no licence", and every write unit is all or nothing.
//!
//! **Time.** "Today" is the DATABASE's `CURRENT_DATE`, in the database's own time zone (VEZHA-180: the agent handshake compares licence dates
//! with it, so the labels the routes show and the releases the writes make must too); the instants (`paused_at`, `cancelled_at`,
//! `deleted_at`) are the database's `now()`. The double takes both from the injected clock (the UTC day).
//!
//! | method | the change or the fact | before |
//! |---|---|---|
//! | [`Licences::create`] | a licence for a customer: the start (the day AFTER today unless given), the end, the row, read back with the label | `create_license`: `SELECT CURRENT_DATE + 1`, the insert, the read |
//! | [`Licences::pause`], [`Licences::unpause`] | the pause mark of a live licence, ONE unit under the licence's advisory lock | `pause_license`, `unpause_license` |
//! | [`Licences::cancellation_state`] | whether a live licence is already cancelled (`None`: not there or deleted) | the pre-read of `cancel_license` for a text with a NUL |
//! | [`Licences::cancel`] | the cancel and the release of the licence's assignments, ONE unit under the licence's lock | `cancel_license` (`http/platform_admin_ops.rs`) |
//! | [`Licences::delete`] | the soft delete and the release of the licence's assignments, ONE unit under the licence's lock | `delete_license` |
//! | [`Licences::issue`] | a licence minted for ONE server: the server activated, its assignments released, the licence, its assignment, the audit row, ONE unit under the server's lock | `issue_license_to_server` (`ISSUE_LICENSE_SQL`, a six-step data-modifying CTE) |
//! | [`Licences::assign`] | an existing licence attached to a server, ONE unit under the server's and the licence's locks | `assign_license_to_server` (`ASSIGN_LICENSE_SQL`) |
//! | [`Licences::assignments`] | the assignments of a server, the labels judged on the database's day | `list_server_license_assignments` |
//! | [`Licences::log`] | the legacy per-day log of a server (a table that exists only on a deployment that came from the `.NET` application) | `get_server_license_log` |
//!
//! The advisory locks (the keys are the text of the old statements, so a replica on the old code and one on this code exclude each other):
//! the licence's `vezha:license:<id>`, the server's `vezha:license-server:<id>`, ALWAYS taken inside the unit and BEFORE its first read of
//! licence rows, the server's before the licence's (no cycle can form). A writer of one licence's own rows (pause, unpause, cancel, delete)
//! takes the licence's lock only.
//!
//! Rules every implementation keeps (the contract suite pins them against the double and the real adapter):
//!
//! * a unit that is refused (`NotFound`, `AlreadyCancelled`, `LicenceNotFound`, ...) writes NOTHING; a unit that fails at any step writes
//!   nothing either (the audit row of an issue and of an assign is part of the unit: no row, no change);
//! * [`Licences::pause`] marks only a live (not deleted), not cancelled, not already paused licence; a cancelled one is
//!   [`PauseOutcome::Cancelled`], every other miss is [`PauseOutcome::NotFound`]; [`Licences::unpause`] clears only a paused live licence;
//! * [`Licences::cancel`] marks a live, not cancelled licence (`cancelled_at`, the reason, the comment, `is_active = false`) and deactivates
//!   its not yet deactivated assignments with today's date, in the SAME unit; the time and reason of the FIRST cancel are never overwritten;
//! * [`Licences::delete`] marks a live licence deleted and deactivates its not yet deactivated assignments with today's date, in the SAME
//!   unit; it leaves `is_active` alone;
//! * [`Licences::issue`] answers `ServerNotFound` and writes nothing when the server row is gone; otherwise it sets the server's
//!   `ingest_mode` to `Active`, deactivates EVERY not yet deactivated assignment of the server with today's date (unconditionally: with a start
//!   in the future the server holds no licence until the new one starts), inserts the licence (`customer`, `level`, `start`, `duration`,
//!   `end`, the admin as its creator) and its assignment (activating on the licence's start date), and writes ONE `LicenseIssue` audit row
//!   under the server's cluster (the admin as the actor, the server as the target, metadata of the licence id, its level and the assignment
//!   id); a start before the first date the database can store is [`IssueOutcome::StartOutOfRange`] and nothing is written;
//! * [`Licences::assign`] answers `ServerNotFound` (the server row is gone) or `LicenceNotFound` (no such licence, or a customer's free TRIAL
//!   that ANOTHER server holds: an assignment not yet deactivated on another server; the same server again is allowed) and writes nothing;
//!   otherwise it inserts the assignment activating TODAY, deactivates the server's other not yet deactivated assignments with today's date
//!   ONLY when the new licence is in force today (active, not paused, not cancelled, not deleted, `start <= today <= end`: otherwise the
//!   previous assignment stays, so the server is never left without a licence by an attach of one that does not license it yet), and writes
//!   ONE `LicenseAssign` audit row (the caller as the actor, metadata of the licence id and the assignment id); the licence's existence
//!   is the only check of it (whose licence it is is the caller's rule); a deleted, cancelled or paused licence is attached like any other;
//! * [`Licences::assignments`] orders by the activation day, newest first, and labels `pending` an assignment that is not deactivated and
//!   activates after today;
//! * [`Licences::log`] answers an empty list when the legacy table is not there; with `from` and `to` both given it is that range (both
//!   included), with `from` alone it is every day from it, with anything else (`to` alone included) the newest 90 days; newest first.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{Day, Timestamp};
use vezha_domain::license_duration::DurationRefusal;

use crate::repo::RepoError;

/// A licence as the routes show it. `active_today` is the label of the response (`is_active`): not paused, cancelled or deleted, and today
/// within its dates, judged on the database's day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicenceRow {
    /// The licence.
    pub id: Uuid,
    /// The customer (an account) it was issued to.
    pub customer_id: Uuid,
    /// Its level, as stored.
    pub level: String,
    /// The first valid day.
    pub start_date: Day,
    /// The duration in months.
    pub duration_months: i32,
    /// The last valid day.
    pub end_date: Day,
    /// When it was paused.
    pub paused_at: Option<Timestamp>,
    /// Why.
    pub pause_reason: Option<String>,
    /// The administrator who made it.
    pub created_by_user_id: Uuid,
    /// When it was made.
    pub created_at: Timestamp,
    /// The label of the response.
    pub active_today: bool,
    /// When it was cancelled.
    pub cancelled_at: Option<Timestamp>,
    /// Why.
    pub cancel_reason: Option<String>,
    /// The administrator's comment.
    pub cancel_comment: Option<String>,
    /// When it was deleted.
    pub deleted_at: Option<Timestamp>,
}

/// An assignment of a licence to a server, with the licence's level and dates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignmentRow {
    /// The assignment.
    pub id: Uuid,
    /// The server.
    pub server_id: Uuid,
    /// The licence.
    pub license_id: Uuid,
    /// The day it activates.
    pub activates_at: Day,
    /// The day it was deactivated.
    pub deactivated_at: Option<Day>,
    /// Not deactivated and activating after the database's today.
    pub pending_today: bool,
    /// The licence's level.
    pub level: String,
    /// The licence's duration in months.
    pub duration_months: i32,
    /// The licence's last day.
    pub end_date: Day,
}

/// A row of the legacy per-day licence log of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRow {
    /// The row.
    pub id: Uuid,
    /// The server.
    pub server_id: Uuid,
    /// The server's name.
    pub server_name: String,
    /// The licence in force that day.
    pub license_id: Option<Uuid>,
    /// The day.
    pub date: Day,
    /// The level.
    pub level: String,
}

/// A licence to create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLicence {
    /// The customer.
    pub customer: Uuid,
    /// The level (already validated).
    pub level: String,
    /// The first day, or `None` for the day after the database's today.
    pub start: Option<Day>,
    /// The duration (already within the documented range).
    pub duration_months: i32,
    /// The administrator.
    pub created_by: Uuid,
    /// The id of the new licence.
    pub id: Uuid,
}

/// The answer of [`Licences::create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    /// Stored, read back.
    Created(Box<LicenceRow>),
    /// The start date plus the duration is not a supported date.
    EndRefused(DurationRefusal),
    /// The customer is not an account (the foreign key refused the row); nothing was written.
    CustomerNotFound,
    /// The start date is before the first date the database can store; nothing was written.
    StartOutOfRange,
}

/// The answer of [`Licences::pause`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PauseOutcome {
    /// Paused; the row as it is now.
    Paused(Box<LicenceRow>),
    /// The licence is cancelled (and not deleted): it cannot be paused.
    Cancelled,
    /// Unknown, deleted or already paused.
    NotFound,
}

/// The answer of [`Licences::cancel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Cancelled; the row as it is now.
    Cancelled(Box<LicenceRow>),
    /// Unknown or deleted.
    NotFound,
    /// Already cancelled; nothing was written.
    AlreadyCancelled,
}

/// A licence minted for one server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueLicence {
    /// The server.
    pub server_id: Uuid,
    /// The new licence's id.
    pub licence_id: Uuid,
    /// The customer (the maker of the server's cluster).
    pub customer: Uuid,
    /// The level (already validated).
    pub level: String,
    /// The first day.
    pub start: Day,
    /// The duration in months, from the two dates.
    pub duration_months: i32,
    /// The last day.
    pub end: Day,
    /// The administrator: the licence's creator and the actor of the audit row.
    pub admin: Uuid,
    /// The new assignment's id.
    pub assignment_id: Uuid,
    /// The client address of the audit row.
    pub ip: Option<String>,
}

/// The answer of [`Licences::issue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssueOutcome {
    /// Issued; the licence as the response shows it.
    Issued(Box<LicenceRow>),
    /// The server row is gone; nothing was written.
    ServerNotFound,
    /// The start date is before the first date the database can store; nothing was written.
    StartOutOfRange,
}

/// A licence attached to a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignLicence {
    /// The server.
    pub server_id: Uuid,
    /// The licence.
    pub licence_id: Uuid,
    /// The new assignment's id.
    pub assignment_id: Uuid,
    /// The caller: an owner, an Admin of the cluster or a platform admin (the actor of the audit row).
    pub caller: Uuid,
    /// The client address of the audit row.
    pub ip: Option<String>,
}

/// The answer of [`Licences::assign`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssignOutcome {
    /// Attached; the assignment as the response shows it.
    Assigned(Box<AssignmentRow>),
    /// The server row is gone; nothing was written.
    ServerNotFound,
    /// No such licence, or a trial another server holds; nothing was written.
    LicenceNotFound,
}

/// A step of a unit that failed (the caller keeps the text each always had).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The unit could not be started (no connection, `BEGIN` failed).
    Begin,
    /// The advisory lock of the licence or of the server (the first).
    Lock,
    /// The row lock of the server (`FOR KEY SHARE`) before an attach.
    LockServerRow,
    /// The read of the database's date.
    Date,
    /// The main write of the unit (the insert, the update, the delete of the licence or the assignment).
    Write,
    /// The second read of a refused unit (a cancelled licence told from a missing one).
    Lookup,
    /// The release of the assignments.
    Release,
    /// The audit row.
    Audit,
    /// The read of the result.
    ReadBack,
    /// The commit.
    Commit,
    /// The probe for the legacy table.
    Probe,
}

/// A unit that failed at a step, with the store's error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepError {
    /// Where it failed.
    pub step: Step,
    /// Why.
    pub error: RepoError,
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.step, self.error)
    }
}

impl std::error::Error for StepError {}

/// The licences of the platform (Postgres, VEZHA-29 S-RAW-11).
#[async_trait]
pub trait Licences: Send + Sync {
    /// Creates a licence (see the module comment).
    async fn create(&self, licence: &NewLicence) -> Result<CreateOutcome, StepError>;

    /// Pauses a live licence with a reason.
    async fn pause(&self, id: Uuid, reason: &str) -> Result<PauseOutcome, StepError>;

    /// Clears the pause of a paused live licence; `None` when there is none.
    async fn unpause(&self, id: Uuid) -> Result<Option<LicenceRow>, StepError>;

    /// `Some(already cancelled)` for a live licence, `None` for an unknown or deleted one.
    async fn cancellation_state(&self, id: Uuid) -> Result<Option<bool>, RepoError>;

    /// Cancels a live licence and releases its assignments.
    async fn cancel(
        &self,
        id: Uuid,
        reason: &str,
        comment: Option<&str>,
    ) -> Result<CancelOutcome, StepError>;

    /// Soft-deletes a live licence and releases its assignments; `true` when it was deleted now.
    async fn delete(&self, id: Uuid) -> Result<bool, StepError>;

    /// Mints a licence for one server.
    async fn issue(&self, request: &IssueLicence) -> Result<IssueOutcome, StepError>;

    /// Attaches an existing licence to a server.
    async fn assign(&self, request: &AssignLicence) -> Result<AssignOutcome, StepError>;

    /// The assignments of a server, newest activation first.
    async fn assignments(&self, server_id: Uuid) -> Result<Vec<AssignmentRow>, RepoError>;

    /// The legacy daily log of a server (see the module comment for the three shapes).
    async fn log(
        &self,
        server_id: Uuid,
        from: Option<Day>,
        to: Option<Day>,
    ) -> Result<Vec<LogRow>, StepError>;
}
