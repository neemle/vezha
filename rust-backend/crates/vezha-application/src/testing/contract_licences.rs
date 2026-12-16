//! The contract suite of the licences port (VEZHA-29 S-RAW-11): `port_contract_licences(port, fixture)`, the checks every implementation
//! must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a disposable
//! database (the adapter's `tests/licences_contract.rs`, database tier). The sections are separate functions (`contract_*`), each on a world
//! of its own (a fresh account, a fresh server), so a plant that breaks one rule names the section that caught it.
//!
//! The suite needs what the port cannot make: accounts (a foreign key), servers in clusters, licence rows in every state, assignment rows
//! as they were left, the audit rows and the ingest mode, the removal of a server, and the legacy log table. Those are the
//! [`LicenceFixture`], one per implementation. Days are always counted from the fixture's `today` (the database's day).

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Day};
use vezha_domain::license_duration::DurationRefusal;

use super::contract_platform_admin_read::day_after;
use crate::licences::{
    AssignLicence, AssignOutcome, CancelOutcome, CreateOutcome, IssueLicence, IssueOutcome,
    Licences, NewLicence, PauseOutcome, Step,
};
use crate::repo::RepoError;

/// A server in its cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerRef {
    /// The cluster.
    pub cluster: Uuid,
    /// The server.
    pub server: Uuid,
}

/// A licence row as a fixture writes it: days are offsets from today.
#[derive(Clone, Debug)]
pub struct LicenceSpec {
    /// The customer.
    pub customer: Uuid,
    /// The level.
    pub level: &'static str,
    /// The first day, in days from today.
    pub start: i64,
    /// The last day, in days from today.
    pub end: i64,
    /// Paused.
    pub paused: bool,
    /// Cancelled (`is_active` is false then).
    pub cancelled: bool,
    /// Deleted.
    pub deleted: bool,
    /// A customer's free trial.
    pub trial: bool,
}

impl LicenceSpec {
    /// A live licence of `customer` valid from 5 days ago to 100 days ahead.
    pub fn in_force(customer: Uuid) -> Self {
        LicenceSpec {
            customer,
            level: "Total",
            start: -5,
            end: 100,
            paused: false,
            cancelled: false,
            deleted: false,
            trial: false,
        }
    }
}

/// The stored marks of a licence the port does not return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LicenceMarks {
    /// `is_active`.
    pub is_active: bool,
    /// `paused_at IS NOT NULL`.
    pub paused: bool,
    /// `cancelled_at IS NOT NULL`.
    pub cancelled: bool,
    /// `deleted_at IS NOT NULL`.
    pub deleted: bool,
    /// The reason of the pause.
    pub pause_reason: Option<String>,
}

/// An assignment row as stored, days in offsets from today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldAssignment {
    /// The row.
    pub id: Uuid,
    /// The licence.
    pub licence: Uuid,
    /// `activates_at`, in days from today.
    pub activates: i64,
    /// `deactivated_at`, in days from today.
    pub deactivated: Option<i64>,
}

/// An audit row as the contract reads it; the metadata is the sorted pairs of its keys and (string) values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// The action.
    pub action: String,
    /// The actor.
    pub actor: Uuid,
    /// The resource type.
    pub resource_type: String,
    /// The target.
    pub resource: Option<Uuid>,
    /// The metadata, `(key, value)` sorted by key.
    pub metadata: Vec<(String, String)>,
    /// The client address.
    pub ip: Option<String>,
}

/// What the contract needs of an implementation to build worlds and to look behind the port.
#[async_trait]
pub trait LicenceFixture: Send + Sync {
    /// The database's today.
    async fn today(&self) -> Day;
    /// A new account (a customer or an administrator).
    async fn account(&self) -> Uuid;
    /// A new server in a new cluster of a new owner.
    async fn server(&self) -> ServerRef;
    /// A new licence row.
    async fn licence(&self, spec: LicenceSpec) -> Uuid;
    /// A new assignment row.
    async fn assignment(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
    ) -> Uuid;
    /// Every assignment row of a server (deactivated ones too), ordered by activation then id.
    async fn held(&self, server: Uuid) -> Vec<HeldAssignment>;
    /// The marks of a licence.
    async fn marks(&self, licence: Uuid) -> Option<LicenceMarks>;
    /// The audit rows of a cluster, oldest first.
    async fn audit_of(&self, cluster: Uuid) -> Vec<AuditEntry>;
    /// Whether the server's ingest mode is `Active`.
    async fn ingest_active(&self, server: Uuid) -> bool;
    /// Removes the server row (its assignments go with it).
    async fn remove_server(&self, server: Uuid);
    /// Makes the legacy log table (when it does not exist) and stores `rows` (server, licence, days from today, level).
    async fn legacy_log(&self, rows: &[(Uuid, Option<Uuid>, i64, &'static str)]);
}

fn day(today: Day, offset: i64) -> Day {
    day_after(today, offset)
}

fn pairs(items: &[(&str, Uuid)]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = items
        .iter()
        .map(|(k, id)| ((*k).to_string(), id.to_string()))
        .collect();
    v.sort();
    v
}

/// The checks every implementation of [`Licences`] must pass.
pub async fn port_contract_licences(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    contract_create(port, fixture).await;
    contract_pause_unpause(port, fixture).await;
    contract_cancel(port, fixture).await;
    contract_delete(port, fixture).await;
    contract_issue(port, fixture).await;
    contract_assign_releases_only_when_in_force(port, fixture).await;
    contract_assign_trial(port, fixture).await;
    contract_assign_refusals(port, fixture).await;
    contract_assign_audit(port, fixture).await;
    contract_assignments(port, fixture).await;
    contract_log(port, fixture).await;
}

/// A licence of a customer: the start defaults to the day AFTER today, the end is the start plus the months, the label is today's.
pub async fn contract_create(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let today = fixture.today().await;
    let admin = fixture.account().await;
    let customer = fixture.account().await;
    let new = |id: Uuid, start: Option<Day>, months: i32| NewLicence {
        customer,
        level: "Total".to_string(),
        start,
        duration_months: months,
        created_by: admin,
        id,
    };
    let id = fixture.account().await; // any unused id
    let CreateOutcome::Created(row) = port.create(&new(id, None, 12)).await.expect("create") else {
        panic!("create: a licence of a customer is created");
    };
    assert_eq!(row.id, id, "create: the id is the caller's");
    assert_eq!(row.customer_id, customer, "create: the customer");
    assert_eq!(row.created_by_user_id, admin, "create: the creator");
    assert_eq!(
        row.start_date,
        day(today, 1),
        "create: the start defaults to the day AFTER the database's today"
    );
    assert_eq!(
        row.end_date,
        datetime::add_months(day(today, 1), 12).expect("a date"),
        "create: the end is the start plus the months"
    );
    assert_eq!(row.duration_months, 12, "create: the months");
    assert!(
        !row.active_today,
        "create: a licence that starts tomorrow is not active today"
    );
    assert!(
        row.paused_at.is_none() && row.cancelled_at.is_none() && row.deleted_at.is_none(),
        "create: no mark on a new licence"
    );
    assert_eq!(
        fixture.marks(id).await,
        Some(LicenceMarks {
            is_active: true,
            paused: false,
            cancelled: false,
            deleted: false,
            pause_reason: None
        }),
        "create: stored live"
    );
    // a start today is active today; a start in the past ends where the months say
    let today_id = fixture.account().await;
    let CreateOutcome::Created(row) = port
        .create(&new(today_id, Some(today), 0))
        .await
        .expect("create")
    else {
        panic!("create: a start today is created");
    };
    assert!(
        row.active_today,
        "create: a licence of zero months that starts today is active today (it ends the day it starts)"
    );
    assert_eq!(
        row.end_date, today,
        "create: zero months end the day they start"
    );
    let past_id = fixture.account().await;
    let CreateOutcome::Created(row) = port
        .create(&new(past_id, Some(day(today, -400)), 12))
        .await
        .expect("create")
    else {
        panic!("create: a start in the past is created");
    };
    assert!(
        !row.active_today,
        "create: a licence that ended is not active today"
    );
    // the refusals write nothing
    let mut unknown = new(fixture.account().await, None, 3);
    unknown.customer = Uuid::from_u128(0x5a11_0000_0000_0000_0000_0000_0000_0001);
    assert_eq!(
        port.create(&unknown).await.expect("create"),
        CreateOutcome::CustomerNotFound,
        "create: a customer that is no account is refused"
    );
    assert!(
        fixture.marks(unknown.id).await.is_none(),
        "create: a refused licence is not stored"
    );
    let last = datetime::parse_day("+262142-12-31").expect("the last supported day");
    let end_id = fixture.account().await;
    assert_eq!(
        port.create(&new(end_id, Some(last), 1))
            .await
            .expect("create"),
        CreateOutcome::EndRefused(DurationRefusal::EndDateOutOfRange),
        "create: an end past the last supported date is refused"
    );
    assert!(
        fixture.marks(end_id).await.is_none(),
        "create: nothing stored for it"
    );
    let early = datetime::parse_day("-4713-11-23").expect("a day before the first storable one");
    let early_id = fixture.account().await;
    assert_eq!(
        port.create(&new(early_id, Some(early), 1))
            .await
            .expect("create"),
        CreateOutcome::StartOutOfRange,
        "create: a start before the first date the database can store is refused"
    );
    assert!(
        fixture.marks(early_id).await.is_none(),
        "create: nothing stored for it"
    );
    let first = datetime::parse_day("-4713-11-24").expect("the first storable day");
    let first_id = fixture.account().await;
    assert!(
        matches!(
            port.create(&new(first_id, Some(first), 1))
                .await
                .expect("create"),
            CreateOutcome::Created(_)
        ),
        "create: the first storable day is created"
    );
}

/// A pause marks a live, uncancelled, unpaused licence with its reason; a cancelled one is told apart; an unpause clears only a pause.
pub async fn contract_pause_unpause(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let customer = fixture.account().await;
    let live = fixture.licence(LicenceSpec::in_force(customer)).await;
    let PauseOutcome::Paused(row) = port.pause(live, "overdue").await.expect("pause") else {
        panic!("pause: a live licence is paused");
    };
    assert!(row.paused_at.is_some(), "pause: paused_at is set");
    assert_eq!(
        row.pause_reason.as_deref(),
        Some("overdue"),
        "pause: the reason"
    );
    assert!(
        !row.active_today,
        "pause: a paused licence is not active today (the label is read after the write)"
    );
    assert_eq!(
        port.pause(live, "again").await.expect("pause"),
        PauseOutcome::NotFound,
        "pause: a paused licence is not paused again"
    );
    assert_eq!(
        fixture
            .marks(live)
            .await
            .expect("marks")
            .pause_reason
            .as_deref(),
        Some("overdue"),
        "pause: the first reason stays"
    );
    let cancelled = fixture
        .licence(LicenceSpec {
            cancelled: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert_eq!(
        port.pause(cancelled, "x").await.expect("pause"),
        PauseOutcome::Cancelled,
        "pause: a cancelled licence is told apart"
    );
    let deleted = fixture
        .licence(LicenceSpec {
            deleted: true,
            cancelled: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert_eq!(
        port.pause(deleted, "x").await.expect("pause"),
        PauseOutcome::NotFound,
        "pause: a deleted licence is not found, even a cancelled one"
    );
    assert_eq!(
        port.pause(Uuid::from_u128(0xdead), "x")
            .await
            .expect("pause"),
        PauseOutcome::NotFound,
        "pause: an unknown licence is not found"
    );
    // unpause
    let row = port
        .unpause(live)
        .await
        .expect("unpause")
        .expect("unpause: a paused licence");
    assert!(
        row.paused_at.is_none() && row.pause_reason.is_none(),
        "unpause: the pause is cleared with its reason"
    );
    assert!(row.active_today, "unpause: active again");
    assert!(
        port.unpause(live).await.expect("unpause").is_none(),
        "unpause: a licence that is not paused is not found"
    );
    let paused_deleted = fixture
        .licence(LicenceSpec {
            paused: true,
            deleted: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert!(
        port.unpause(paused_deleted)
            .await
            .expect("unpause")
            .is_none(),
        "unpause: a deleted licence is not found"
    );
    let paused_cancelled = fixture
        .licence(LicenceSpec {
            paused: true,
            cancelled: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert!(
        port.unpause(paused_cancelled)
            .await
            .expect("unpause")
            .is_some(),
        "unpause: a paused licence is unpaused even when it is cancelled too"
    );
}

/// A cancel marks the licence and releases its assignments with today's date, once; the first cancel's reason is never overwritten.
pub async fn contract_cancel(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let today = fixture.today().await;
    let customer = fixture.account().await;
    let licence = fixture.licence(LicenceSpec::in_force(customer)).await;
    let other = fixture.licence(LicenceSpec::in_force(customer)).await;
    let server = fixture.server().await;
    let held = fixture.assignment(server.server, licence, -3, None).await;
    let kept = fixture.assignment(server.server, other, -2, None).await;
    let released = fixture
        .assignment(server.server, licence, -9, Some(-8))
        .await;
    assert_eq!(
        port.cancellation_state(licence).await.expect("state"),
        Some(false),
        "cancel: a live licence is not cancelled"
    );
    let CancelOutcome::Cancelled(row) = port
        .cancel(licence, "asked", Some("by phone"))
        .await
        .expect("cancel")
    else {
        panic!("cancel: a live licence is cancelled");
    };
    assert!(row.cancelled_at.is_some(), "cancel: cancelled_at");
    assert_eq!(
        row.cancel_reason.as_deref(),
        Some("asked"),
        "cancel: the reason"
    );
    assert_eq!(
        row.cancel_comment.as_deref(),
        Some("by phone"),
        "cancel: the comment"
    );
    assert!(!row.active_today, "cancel: not active today");
    let marks = fixture.marks(licence).await.expect("marks");
    assert!(
        marks.cancelled && !marks.is_active,
        "cancel: is_active is cleared"
    );
    let rows = fixture.held(server.server).await;
    let find = |id: Uuid| rows.iter().find(|r| r.id == id).expect("a row").clone();
    assert_eq!(
        find(held).deactivated,
        Some(0),
        "cancel: the licence's assignment is deactivated with today's date"
    );
    assert_eq!(
        find(kept).deactivated,
        None,
        "cancel: the assignment of ANOTHER licence is untouched"
    );
    assert_eq!(
        find(released).deactivated,
        Some(-8),
        "cancel: an assignment that was released keeps its date"
    );
    assert_eq!(
        port.cancellation_state(licence).await.expect("state"),
        Some(true),
        "cancel: the state says cancelled"
    );
    assert_eq!(
        port.cancel(licence, "second", None).await.expect("cancel"),
        CancelOutcome::AlreadyCancelled,
        "cancel: a second cancel is refused"
    );
    assert_eq!(
        fixture.audit_of(server.cluster).await.len(),
        0,
        "cancel: no audit row"
    );
    let CancelOutcome::Cancelled(_) = port.cancel(other, "x", None).await.expect("cancel") else {
        panic!("cancel: a licence cancelled without a comment");
    };
    let row = port
        .cancel(Uuid::from_u128(0xdead), "x", None)
        .await
        .expect("cancel");
    assert_eq!(row, CancelOutcome::NotFound, "cancel: unknown");
    let deleted = fixture
        .licence(LicenceSpec {
            deleted: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert_eq!(
        port.cancel(deleted, "x", None).await.expect("cancel"),
        CancelOutcome::NotFound,
        "cancel: a deleted licence is not found"
    );
    assert_eq!(
        port.cancellation_state(deleted).await.expect("state"),
        None,
        "cancel: a deleted licence has no state"
    );
    let _ = today;
}

/// A delete marks the licence and releases its assignments with today's date, once.
pub async fn contract_delete(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let customer = fixture.account().await;
    let licence = fixture.licence(LicenceSpec::in_force(customer)).await;
    let other = fixture.licence(LicenceSpec::in_force(customer)).await;
    let a = fixture.server().await;
    let b = fixture.server().await;
    let on_a = fixture.assignment(a.server, licence, -3, None).await;
    let on_b = fixture.assignment(b.server, licence, 2, None).await;
    let elsewhere = fixture.assignment(a.server, other, -1, None).await;
    assert!(
        port.delete(licence).await.expect("delete"),
        "delete: a live licence is deleted"
    );
    let marks = fixture.marks(licence).await.expect("marks");
    assert!(marks.deleted, "delete: deleted_at is set");
    assert!(marks.is_active, "delete: is_active is left alone");
    let rows_a = fixture.held(a.server).await;
    let rows_b = fixture.held(b.server).await;
    let deact = |rows: &[HeldAssignment], id: Uuid| {
        rows.iter().find(|r| r.id == id).expect("a row").deactivated
    };
    assert_eq!(
        deact(&rows_a, on_a),
        Some(0),
        "delete: released with today's date"
    );
    assert_eq!(
        deact(&rows_b, on_b),
        Some(0),
        "delete: a pending assignment is released as well"
    );
    assert_eq!(
        deact(&rows_a, elsewhere),
        None,
        "delete: another licence's assignment is untouched"
    );
    assert!(
        !port.delete(licence).await.expect("delete"),
        "delete: a deleted licence is not deleted again"
    );
    assert!(
        !port.delete(Uuid::from_u128(0xdead)).await.expect("delete"),
        "delete: an unknown licence"
    );
    // a cancelled licence can still be deleted
    let cancelled = fixture
        .licence(LicenceSpec {
            cancelled: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    assert!(
        port.delete(cancelled).await.expect("delete"),
        "delete: a cancelled licence is deleted"
    );
}

/// An issue: the server is activated, every assignment of it is released (unconditionally), the licence and its assignment are stored,
/// and ONE audit row says so.
pub async fn contract_issue(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let today = fixture.today().await;
    let admin = fixture.account().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    let old = fixture.licence(LicenceSpec::in_force(customer)).await;
    let a1 = fixture.assignment(server.server, old, -4, None).await;
    let a2 = fixture.assignment(server.server, old, 3, None).await;
    let a3 = fixture.assignment(server.server, old, -30, Some(-20)).await;
    assert!(
        !fixture.ingest_active(server.server).await,
        "issue: a new server is not active yet"
    );
    let request = |licence: Uuid, assignment: Uuid, start: Day, end: Day| IssueLicence {
        server_id: server.server,
        licence_id: licence,
        customer,
        level: "Level360".to_string(),
        start,
        duration_months: 2,
        end,
        admin,
        assignment_id: assignment,
        ip: Some("203.0.113.9".to_string()),
    };
    let new_licence = fixture.account().await;
    let new_assignment = fixture.account().await;
    let IssueOutcome::Issued(row) = port
        .issue(&request(
            new_licence,
            new_assignment,
            day(today, 5),
            day(today, 65),
        ))
        .await
        .expect("issue")
    else {
        panic!("issue: a server that is there is issued to");
    };
    assert_eq!(row.id, new_licence, "issue: the licence's id");
    assert_eq!(row.customer_id, customer, "issue: the customer");
    assert_eq!(
        row.created_by_user_id, admin,
        "issue: the administrator is the creator"
    );
    assert_eq!(row.level, "Level360", "issue: the level");
    assert_eq!(row.duration_months, 2, "issue: the months");
    assert!(
        !row.active_today,
        "issue: a licence that starts in 5 days is not active today"
    );
    assert!(
        fixture.ingest_active(server.server).await,
        "issue: the server's ingest is activated"
    );
    let rows = fixture.held(server.server).await;
    let find = |id: Uuid| rows.iter().find(|r| r.id == id).expect("a row").clone();
    assert_eq!(
        find(a1).deactivated,
        Some(0),
        "issue: the assignment in force is released with today's date"
    );
    assert_eq!(
        find(a2).deactivated,
        Some(0),
        "issue: a PENDING assignment is released too (the release is unconditional)"
    );
    assert_eq!(
        find(a3).deactivated,
        Some(-20),
        "issue: a released assignment keeps its date"
    );
    let fresh = find(new_assignment);
    assert_eq!(
        fresh.licence, new_licence,
        "issue: the assignment's licence"
    );
    assert_eq!(
        fresh.activates, 5,
        "issue: the assignment activates on the licence's start"
    );
    assert_eq!(fresh.deactivated, None, "issue: the new assignment is open");
    assert_eq!(rows.len(), 4, "issue: exactly one assignment was added");
    let audit = fixture.audit_of(server.cluster).await;
    assert_eq!(audit.len(), 1, "issue: ONE audit row");
    assert_eq!(
        audit[0],
        AuditEntry {
            action: "LicenseIssue".to_string(),
            actor: admin,
            resource_type: "Server".to_string(),
            resource: Some(server.server),
            metadata: {
                let mut m = pairs(&[
                    ("assignment_id", new_assignment),
                    ("license_id", new_licence),
                ]);
                m.push(("level".to_string(), "Level360".to_string()));
                m.sort();
                m
            },
            ip: Some("203.0.113.9".to_string()),
        },
        "issue: the audit row names the admin, the server, the licence, its level and the assignment"
    );
    // a second issue releases the first one's assignment and writes a second audit row
    let second_licence = fixture.account().await;
    let second_assignment = fixture.account().await;
    let mut again = request(
        second_licence,
        second_assignment,
        day(today, -2),
        day(today, 58),
    );
    again.ip = None;
    assert!(
        matches!(
            port.issue(&again).await.expect("issue"),
            IssueOutcome::Issued(r) if r.active_today
        ),
        "issue: a licence that started 2 days ago is active today"
    );
    let rows = fixture.held(server.server).await;
    assert_eq!(
        rows.iter()
            .filter(|r| r.deactivated.is_none())
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        vec![second_assignment],
        "issue: the new assignment is the ONLY open one"
    );
    assert_eq!(
        fixture.audit_of(server.cluster).await.len(),
        2,
        "issue: a second audit row"
    );
    // a server that is gone: nothing is written
    let gone = fixture.server().await;
    fixture.remove_server(gone.server).await;
    let ghost_licence = fixture.account().await;
    let mut ghost = request(
        ghost_licence,
        fixture.account().await,
        day(today, 0),
        day(today, 30),
    );
    ghost.server_id = gone.server;
    assert_eq!(
        port.issue(&ghost).await.expect("issue"),
        IssueOutcome::ServerNotFound,
        "issue: a server that is gone"
    );
    assert!(
        fixture.marks(ghost_licence).await.is_none(),
        "issue: no licence is stored for a server that is gone"
    );
    // the first storable day is issued, the one before is refused and nothing is written
    let early = datetime::parse_day("-4713-11-23").expect("a day");
    let early_licence = fixture.account().await;
    let mut refused = request(
        early_licence,
        fixture.account().await,
        early,
        day(today, 30),
    );
    refused.duration_months = 0;
    assert_eq!(
        port.issue(&refused).await.expect("issue"),
        IssueOutcome::StartOutOfRange,
        "issue: a start before the first storable date"
    );
    assert!(
        fixture.marks(early_licence).await.is_none(),
        "issue: nothing stored"
    );
    assert_eq!(
        fixture
            .held(server.server)
            .await
            .iter()
            .filter(|r| r.deactivated.is_none())
            .count(),
        1,
        "issue: the refused issue released nothing"
    );
    assert_eq!(
        fixture.audit_of(server.cluster).await.len(),
        2,
        "issue: and wrote no audit row"
    );
    // a customer that is no account: the foreign key refuses, and the unit is undone as a whole
    let stray_licence = fixture.account().await;
    let stray_assignment = fixture.account().await;
    let mut stray = request(
        stray_licence,
        stray_assignment,
        day(today, 0),
        day(today, 30),
    );
    stray.customer = Uuid::from_u128(0x5a11_0000_0000_0000_0000_0000_0000_0002);
    let failed = port
        .issue(&stray)
        .await
        .expect_err("issue: no such customer");
    assert!(
        matches!(failed.error, RepoError::Reference { .. }),
        "issue: the foreign key says so: {failed}"
    );
    assert_eq!(failed.step, Step::Write, "issue: at the licence's insert");
    assert_eq!(
        fixture
            .held(server.server)
            .await
            .iter()
            .filter(|r| r.deactivated.is_none())
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        vec![second_assignment],
        "issue: a failed issue undid the release of the open assignment"
    );
    assert_eq!(
        fixture.audit_of(server.cluster).await.len(),
        2,
        "issue: and the audit row"
    );
}

/// An attach releases the server's other assignments ONLY when the new licence is in force today.
pub async fn contract_assign_releases_only_when_in_force(
    port: &dyn Licences,
    fixture: &dyn LicenceFixture,
) {
    let today = fixture.today().await;
    let caller = fixture.account().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    let current = fixture.licence(LicenceSpec::in_force(customer)).await;
    let held = fixture.assignment(server.server, current, -10, None).await;
    let attach = |licence: Uuid, id: Uuid| AssignLicence {
        server_id: server.server,
        licence_id: licence,
        assignment_id: id,
        caller,
        ip: None,
    };
    // not in force today: the previous assignment stays and the new one is stored beside it
    for (name, spec) in [
        (
            "starts tomorrow",
            LicenceSpec {
                start: 1,
                end: 100,
                ..LicenceSpec::in_force(customer)
            },
        ),
        (
            "ended yesterday",
            LicenceSpec {
                start: -100,
                end: -1,
                ..LicenceSpec::in_force(customer)
            },
        ),
        (
            "paused",
            LicenceSpec {
                paused: true,
                ..LicenceSpec::in_force(customer)
            },
        ),
        (
            "cancelled",
            LicenceSpec {
                cancelled: true,
                ..LicenceSpec::in_force(customer)
            },
        ),
        (
            "deleted",
            LicenceSpec {
                deleted: true,
                ..LicenceSpec::in_force(customer)
            },
        ),
    ] {
        let licence = fixture.licence(spec).await;
        let id = fixture.account().await;
        let AssignOutcome::Assigned(row) = port.assign(&attach(licence, id)).await.expect("assign")
        else {
            panic!("assign ({name}): the attach is stored");
        };
        assert_eq!(row.id, id, "assign ({name}): the assignment's id");
        let rows = fixture.held(server.server).await;
        assert_eq!(
            rows.iter().find(|r| r.id == held).expect("row").deactivated,
            None,
            "assign ({name}): a licence that does not license the server today releases nothing"
        );
    }
    // ends today / starts today: in force
    for (name, start, end) in [("ends today", -30, 0), ("starts today", 0, 30)] {
        let licence = fixture
            .licence(LicenceSpec {
                start,
                end,
                ..LicenceSpec::in_force(customer)
            })
            .await;
        let id = fixture.account().await;
        let before = fixture
            .held(server.server)
            .await
            .iter()
            .filter(|r| r.deactivated.is_none())
            .count();
        assert!(
            before >= 1,
            "assign ({name}): something is open to be released"
        );
        let AssignOutcome::Assigned(row) = port.assign(&attach(licence, id)).await.expect("assign")
        else {
            panic!("assign ({name}): stored");
        };
        assert_eq!(
            row.activates_at, today,
            "assign ({name}): the assignment activates TODAY"
        );
        assert!(!row.pending_today, "assign ({name}): not pending");
        assert_eq!(
            row.end_date,
            day(today, end),
            "assign ({name}): the licence's last day"
        );
        let open: Vec<Uuid> = fixture
            .held(server.server)
            .await
            .iter()
            .filter(|r| r.deactivated.is_none())
            .map(|r| r.id)
            .collect();
        assert_eq!(
            open,
            vec![id],
            "assign ({name}): a licence in force today releases every other open assignment and is the only open one"
        );
        let rows = fixture.held(server.server).await;
        assert_eq!(
            rows.iter().find(|r| r.id == held).expect("row").deactivated,
            Some(0),
            "assign ({name}): released with today's date"
        );
    }
}

/// A trial is bound to ONE server: another server cannot take it while a server holds it.
pub async fn contract_assign_trial(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let caller = fixture.account().await;
    let customer = fixture.account().await;
    let a = fixture.server().await;
    let b = fixture.server().await;
    let trial = fixture
        .licence(LicenceSpec {
            trial: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    let first = fixture.account().await;
    let attach = |server: Uuid, licence: Uuid| AssignLicence {
        server_id: server,
        licence_id: licence,
        assignment_id: first,
        caller,
        ip: None,
    };
    // nobody holds it: the first server takes it
    assert!(
        matches!(
            port.assign(&attach(a.server, trial)).await.expect("assign"),
            AssignOutcome::Assigned(_)
        ),
        "assign trial: a trial nobody holds is attached"
    );
    assert_eq!(
        port.assign(&AssignLicence {
            assignment_id: fixture.account().await,
            ..attach(b.server, trial)
        })
        .await
        .expect("assign"),
        AssignOutcome::LicenceNotFound,
        "assign trial: a second server cannot take a held trial (it is refused like an unknown licence)"
    );
    assert!(
        fixture.held(b.server).await.is_empty(),
        "assign trial: the refusal wrote nothing"
    );
    assert!(
        fixture.audit_of(b.cluster).await.is_empty(),
        "assign trial: and no audit row"
    );
    assert!(
        matches!(
            port.assign(&AssignLicence {
                assignment_id: fixture.account().await,
                ..attach(a.server, trial)
            })
            .await
            .expect("assign"),
            AssignOutcome::Assigned(_)
        ),
        "assign trial: the server that holds it takes it again"
    );
    // once nobody holds it (the holder is gone) another server can
    fixture.remove_server(a.server).await;
    assert!(
        matches!(
            port.assign(&AssignLicence {
                assignment_id: fixture.account().await,
                ..attach(b.server, trial)
            })
            .await
            .expect("assign"),
            AssignOutcome::Assigned(_)
        ),
        "assign trial: a trial nobody holds is attached to another server"
    );
    // an ordinary licence goes to any number of servers
    let c = fixture.server().await;
    let ordinary = fixture.licence(LicenceSpec::in_force(customer)).await;
    for server in [b.server, c.server] {
        assert!(
            matches!(
                port.assign(&AssignLicence {
                    assignment_id: fixture.account().await,
                    ..attach(server, ordinary)
                })
                .await
                .expect("assign"),
                AssignOutcome::Assigned(_)
            ),
            "assign trial: an ordinary licence is not limited"
        );
    }
}

/// The refusals of an attach write nothing.
pub async fn contract_assign_refusals(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let caller = fixture.account().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    let licence = fixture.licence(LicenceSpec::in_force(customer)).await;
    let current = fixture.licence(LicenceSpec::in_force(customer)).await;
    let held = fixture.assignment(server.server, current, -1, None).await;
    let unknown = AssignLicence {
        server_id: server.server,
        licence_id: Uuid::from_u128(0xdead),
        assignment_id: fixture.account().await,
        caller,
        ip: None,
    };
    assert_eq!(
        port.assign(&unknown).await.expect("assign"),
        AssignOutcome::LicenceNotFound,
        "assign: an unknown licence"
    );
    let rows = fixture.held(server.server).await;
    assert_eq!(
        rows.len(),
        1,
        "assign: nothing was added for an unknown licence"
    );
    assert_eq!(rows[0].deactivated, None, "assign: nothing was released");
    assert!(
        fixture.audit_of(server.cluster).await.is_empty(),
        "assign: no audit row"
    );
    let gone = fixture.server().await;
    fixture.remove_server(gone.server).await;
    assert_eq!(
        port.assign(&AssignLicence {
            server_id: gone.server,
            licence_id: licence,
            assignment_id: fixture.account().await,
            caller,
            ip: None,
        })
        .await
        .expect("assign"),
        AssignOutcome::ServerNotFound,
        "assign: a server that is gone"
    );
    let _ = held;
}

/// Every attach writes ONE audit row, whoever the caller.
pub async fn contract_assign_audit(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let caller = fixture.account().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    let licence = fixture.licence(LicenceSpec::in_force(customer)).await;
    let id = fixture.account().await;
    port.assign(&AssignLicence {
        server_id: server.server,
        licence_id: licence,
        assignment_id: id,
        caller,
        ip: Some("198.51.100.7".to_string()),
    })
    .await
    .expect("assign");
    assert_eq!(
        fixture.audit_of(server.cluster).await,
        vec![AuditEntry {
            action: "LicenseAssign".to_string(),
            actor: caller,
            resource_type: "Server".to_string(),
            resource: Some(server.server),
            metadata: pairs(&[("assignment_id", id), ("license_id", licence)]),
            ip: Some("198.51.100.7".to_string()),
        }],
        "assign: ONE audit row, the caller as the actor, the licence and the assignment in the metadata"
    );
    // a deleted licence is attached like any other (the existence of the row is the only check), and is audited
    let deleted = fixture
        .licence(LicenceSpec {
            deleted: true,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    let id2 = fixture.account().await;
    assert!(
        matches!(
            port.assign(&AssignLicence {
                server_id: server.server,
                licence_id: deleted,
                assignment_id: id2,
                caller,
                ip: None,
            })
            .await
            .expect("assign"),
            AssignOutcome::Assigned(_)
        ),
        "assign: a deleted licence is attached like any other"
    );
    assert_eq!(
        fixture.audit_of(server.cluster).await.len(),
        2,
        "assign: and audited"
    );
}

/// The list: newest activation first, `pending` only for an open assignment that activates after today.
pub async fn contract_assignments(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let today = fixture.today().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    assert!(
        port.assignments(server.server)
            .await
            .expect("list")
            .is_empty(),
        "assignments: a server with none"
    );
    let a = fixture
        .licence(LicenceSpec {
            level: "Level360",
            start: -40,
            end: 60,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    let b = fixture
        .licence(LicenceSpec {
            level: "Level720",
            start: 10,
            end: 200,
            ..LicenceSpec::in_force(customer)
        })
        .await;
    let old = fixture.assignment(server.server, a, -30, Some(-5)).await;
    let current = fixture.assignment(server.server, a, -4, None).await;
    let future = fixture.assignment(server.server, b, 10, None).await;
    let cancelled_future = fixture.assignment(server.server, b, 3, Some(1)).await;
    let rows = port.assignments(server.server).await.expect("list");
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![future, cancelled_future, current, old],
        "assignments: newest activation first"
    );
    let by = |id: Uuid| rows.iter().find(|r| r.id == id).expect("a row");
    assert!(
        by(future).pending_today,
        "assignments: open and activating after today is pending"
    );
    assert!(
        !by(current).pending_today && !by(old).pending_today,
        "assignments: an assignment in force or released is not pending"
    );
    assert!(
        !by(cancelled_future).pending_today,
        "assignments: a deactivated assignment that never started is not pending"
    );
    assert_eq!(
        by(current).level,
        "Level360",
        "assignments: the licence's level"
    );
    assert_eq!(
        by(future).level,
        "Level720",
        "assignments: the licence's level"
    );
    assert_eq!(
        by(current).end_date,
        day(today, 60),
        "assignments: the licence's last day"
    );
    assert_eq!(
        by(old).deactivated_at,
        Some(day(today, -5)),
        "assignments: the day it was released"
    );
    assert_eq!(
        by(current).duration_months,
        12,
        "assignments: the licence's months"
    );
}

/// The legacy log: absent table, the three shapes, newest first.
pub async fn contract_log(port: &dyn Licences, fixture: &dyn LicenceFixture) {
    let today = fixture.today().await;
    let customer = fixture.account().await;
    let server = fixture.server().await;
    let other = fixture.server().await;
    let licence = fixture.licence(LicenceSpec::in_force(customer)).await;
    // no table: an empty log, not an error
    assert!(
        port.log(server.server, None, None)
            .await
            .expect("log")
            .is_empty(),
        "log: a deployment without the legacy table answers an empty log"
    );
    let mut rows: Vec<(Uuid, Option<Uuid>, i64, &'static str)> = Vec::new();
    for k in 0..100_i64 {
        rows.push((
            server.server,
            if k % 4 == 0 { None } else { Some(licence) },
            -k,
            if k % 3 == 0 { "Total" } else { "Level360" },
        ));
    }
    rows.push((other.server, Some(licence), -2, "Total"));
    fixture.legacy_log(&rows).await;
    let unbounded = port.log(server.server, None, None).await.expect("log");
    assert_eq!(unbounded.len(), 90, "log: no bound: the newest 90 days");
    assert_eq!(unbounded[0].date, today, "log: newest first");
    assert_eq!(
        unbounded[89].date,
        day(today, -89),
        "log: the 90th is 89 days back"
    );
    assert!(
        unbounded.iter().all(|r| r.server_id == server.server),
        "log: only the server's rows"
    );
    assert!(
        unbounded.iter().all(|r| !r.server_name.is_empty()),
        "log: the server's name is joined in"
    );
    assert_eq!(unbounded[0].license_id, None, "log: a day with no licence");
    assert_eq!(
        unbounded[1].license_id,
        Some(licence),
        "log: a day with a licence"
    );
    assert_eq!(unbounded[0].level, "Total", "log: the level");
    let from = port
        .log(server.server, Some(day(today, -95)), None)
        .await
        .expect("log");
    assert_eq!(
        from.len(),
        96,
        "log: from alone is every day from it, with no limit of 90"
    );
    let both = port
        .log(server.server, Some(day(today, -5)), Some(day(today, -2)))
        .await
        .expect("log");
    assert_eq!(
        both.iter().map(|r| r.date).collect::<Vec<_>>(),
        vec![
            day(today, -2),
            day(today, -3),
            day(today, -4),
            day(today, -5)
        ],
        "log: from and to are both included, newest first"
    );
    let to_only = port
        .log(server.server, None, Some(day(today, -2)))
        .await
        .expect("log");
    assert_eq!(
        to_only.len(),
        90,
        "log: `to` alone is NOT a bound: the newest 90 days, as before"
    );
    assert_eq!(
        to_only[0].date, today,
        "log: `to` alone is NOT a bound: the newest day is today, whatever `to` says"
    );
    assert_eq!(
        port.log(server.server, Some(day(today, 1)), Some(day(today, 9)))
            .await
            .expect("log")
            .len(),
        0,
        "log: a range with no rows"
    );
    let other_rows = port.log(other.server, None, None).await.expect("log");
    assert_eq!(other_rows.len(), 1, "log: another server's rows");
    assert_eq!(other_rows[0].date, day(today, -2), "log: its day");
    fixture.remove_server(other.server).await;
    assert!(
        port.log(other.server, None, None)
            .await
            .expect("log")
            .is_empty(),
        "log: the rows of a server that is gone are not shown"
    );
}
