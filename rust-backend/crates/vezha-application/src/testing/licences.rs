//! The licences double (VEZHA-29 S-RAW-11): the rules of the port over plain collections, as a small database of its own: accounts, servers
//! (with their cluster and ingest mode), licences, assignments, audit rows and the legacy day log. The foreign keys the port can reach are
//! modelled (a licence needs its customer's account, an assignment needs its server), the clock stamps every instant and decides "today"
//! (the real one is the database's, the fixture reads it), and `fail_with` scripts a failing store.
//!
//! The double plays the [`LicenceFixture`] of the contract suite for itself (the adapter's tests bring one over the real tables). One lock
//! guards the whole state and a unit holds it from its first read to its last write: the advisory locks of the real adapter are the
//! double's only lock, and a unit that is refused writes nothing because nothing is written before the last refusal can happen.
//!
//! **Plants.** [`Flaw`] switches a rule of the double off, one at a time ([`InMemoryLicences::with_flaw`]); `licences_tests.rs` runs the
//! whole contract on each and asserts that it goes red naming the rule. A flaw is test code that lives here because the rules it breaks
//! are the double's own.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Day, Timestamp};
use vezha_domain::license_duration;

use super::clock::ManualClock;
use super::contract_licences::{
    AuditEntry, HeldAssignment, LicenceFixture, LicenceMarks, LicenceSpec, ServerRef,
};
use super::contract_platform_admin_read::{day_after, day_of};
use super::favorites::counter_id;
use crate::clock::Clock;
use crate::licences::{
    AssignLicence, AssignOutcome, AssignmentRow, CancelOutcome, CreateOutcome, IssueLicence,
    IssueOutcome, LicenceRow, Licences, LogRow, NewLicence, PauseOutcome, Step, StepError,
};
use crate::repo::RepoError;

/// A rule of the double that a plant switches off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    /// A licence made with no start begins today, not tomorrow.
    CreateStartsToday,
    /// The label `active_today` is always true.
    LabelAlwaysActive,
    /// A pause of a paused licence succeeds and overwrites the reason.
    PauseOverwrites,
    /// A cancelled licence is not told apart from a missing one.
    PauseCancelledIsNotFound,
    /// A cancel leaves the licence's assignments open.
    CancelKeepsAssignments,
    /// A second cancel succeeds and overwrites the first reason.
    CancelOverwrites,
    /// A delete leaves the licence's assignments open.
    DeleteKeepsAssignments,
    /// A delete clears `is_active`.
    DeleteClearsIsActive,
    /// An issue releases only the assignments in force, not the pending ones.
    IssueKeepsPending,
    /// An issue does not activate the server's ingest.
    IssueNoActivation,
    /// An issue writes no audit row.
    IssueNoAudit,
    /// The assignment of an issue activates today instead of on the licence's start.
    IssueActivatesToday,
    /// A refused issue (start out of range) has already released the assignments.
    IssueRefusedStillReleases,
    /// A failed issue leaves the release done.
    IssueFailureKeepsRelease,
    /// An attach releases the server's assignments whether or not the new licence is in force.
    AssignAlwaysReleases,
    /// An attach never releases.
    AssignNeverReleases,
    /// A trial held by another server is attached anyway.
    AssignTrialUnchecked,
    /// An attach activates tomorrow.
    AssignActivatesTomorrow,
    /// An attach writes no audit row.
    AssignNoAudit,
    /// An unknown licence still releases the server's assignments.
    AssignRefusedStillReleases,
    /// The list is oldest first.
    ListOldestFirst,
    /// A deactivated assignment that never started is pending.
    PendingIgnoresDeactivation,
    /// `to` alone bounds the log.
    LogToAloneBounds,
    /// `from` alone is limited to 90 days.
    LogFromIsLimited,
    /// The log is oldest first.
    LogOldestFirst,
}

#[derive(Clone)]
struct LicenceRec {
    id: Uuid,
    customer: Uuid,
    level: String,
    start: Day,
    months: i32,
    end: Day,
    paused_at: Option<Timestamp>,
    pause_reason: Option<String>,
    created_by: Uuid,
    created_at: Timestamp,
    is_active: bool,
    cancelled_at: Option<Timestamp>,
    cancel_reason: Option<String>,
    cancel_comment: Option<String>,
    deleted_at: Option<Timestamp>,
    trial: bool,
}

#[derive(Clone)]
struct AssignmentRec {
    id: Uuid,
    server: Uuid,
    licence: Uuid,
    activates: Day,
    deactivated: Option<Day>,
    seq: usize,
}

struct ServerRec {
    cluster: Uuid,
    active: bool,
    name: String,
}

struct AuditRec {
    cluster: Uuid,
    entry: AuditEntry,
}

struct LogRec {
    server: Uuid,
    licence: Option<Uuid>,
    date: Day,
    level: String,
}

#[derive(Default)]
struct State {
    accounts: HashSet<Uuid>,
    servers: HashMap<Uuid, ServerRec>,
    licences: Vec<LicenceRec>,
    assignments: Vec<AssignmentRec>,
    audit: Vec<AuditRec>,
    /// `None`: the legacy table does not exist.
    log: Option<Vec<LogRec>>,
    failing: Option<RepoError>,
    issued: usize,
    sequence: usize,
}

/// The in-memory licences.
pub struct InMemoryLicences {
    clock: Arc<ManualClock>,
    flaw: Option<Flaw>,
    state: Mutex<State>,
}

fn first_storable() -> Day {
    datetime::parse_day("-4713-11-24").expect("the first date a database can store")
}

impl InMemoryLicences {
    /// An empty store stamping every row with `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryLicences {
            clock,
            flaw: None,
            state: Mutex::new(State::default()),
        }
    }

    /// The same store with one rule switched off (a plant of the contract suite).
    pub fn with_flaw(clock: Arc<ManualClock>, flaw: Flaw) -> Self {
        InMemoryLicences {
            flaw: Some(flaw),
            ..Self::new(clock)
        }
    }

    /// `Some(error)`: every call fails with it until called again with `None`; nothing is changed by a failing call.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == Some(flaw)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn up(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }

    fn unit(&self) -> Result<MutexGuard<'_, State>, StepError> {
        self.up().map_err(|error| StepError {
            step: Step::Begin,
            error,
        })
    }

    fn db_today(&self) -> Day {
        day_of(self.clock.now())
    }

    fn id(&self, kind: u64) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        counter_id(kind, state.issued)
    }

    fn active_today(&self, l: &LicenceRec) -> bool {
        if self.is(Flaw::LabelAlwaysActive) {
            return true;
        }
        let today = self.db_today();
        l.paused_at.is_none()
            && l.cancelled_at.is_none()
            && l.deleted_at.is_none()
            && l.start <= today
            && l.end >= today
    }

    fn row(&self, l: &LicenceRec) -> LicenceRow {
        LicenceRow {
            id: l.id,
            customer_id: l.customer,
            level: l.level.clone(),
            start_date: l.start,
            duration_months: l.months,
            end_date: l.end,
            paused_at: l.paused_at,
            pause_reason: l.pause_reason.clone(),
            created_by_user_id: l.created_by,
            created_at: l.created_at,
            active_today: self.active_today(l),
            cancelled_at: l.cancelled_at,
            cancel_reason: l.cancel_reason.clone(),
            cancel_comment: l.cancel_comment.clone(),
            deleted_at: l.deleted_at,
        }
    }

    fn in_force(&self, l: &LicenceRec) -> bool {
        let today = self.db_today();
        l.is_active
            && l.paused_at.is_none()
            && l.cancelled_at.is_none()
            && l.deleted_at.is_none()
            && l.start <= today
            && l.end >= today
    }

    fn assignment_row(&self, state: &State, a: &AssignmentRec) -> AssignmentRow {
        let licence = state
            .licences
            .iter()
            .find(|l| l.id == a.licence)
            .expect("an assignment has its licence");
        let today = self.db_today();
        AssignmentRow {
            id: a.id,
            server_id: a.server,
            license_id: a.licence,
            activates_at: a.activates,
            deactivated_at: a.deactivated,
            pending_today: if self.is(Flaw::PendingIgnoresDeactivation) {
                a.activates > today
            } else {
                a.deactivated.is_none() && a.activates > today
            },
            level: licence.level.clone(),
            duration_months: licence.months,
            end_date: licence.end,
        }
    }

    fn release_of_licence(&self, state: &mut State, licence: Uuid) {
        let today = self.db_today();
        for a in &mut state.assignments {
            if a.licence == licence && a.deactivated.is_none() {
                a.deactivated = Some(today);
            }
        }
    }

    fn audit_row(state: &mut State, cluster: Uuid, entry: AuditEntry) {
        state.audit.push(AuditRec { cluster, entry });
    }

    fn next_sequence(state: &mut State) -> usize {
        state.sequence += 1;
        state.sequence
    }

    fn insert_licence(&self, state: &mut State, rec: LicenceRec) {
        state.licences.push(rec);
    }
}

#[async_trait]
impl Licences for InMemoryLicences {
    async fn create(&self, licence: &NewLicence) -> Result<CreateOutcome, StepError> {
        let mut state = self.unit()?;
        let today = self.db_today();
        let start = licence.start.unwrap_or_else(|| {
            if self.is(Flaw::CreateStartsToday) {
                today
            } else {
                day_after(today, 1)
            }
        });
        let end = match license_duration::end_date(start, licence.duration_months) {
            Ok(end) => end,
            Err(refusal) => return Ok(CreateOutcome::EndRefused(refusal)),
        };
        if start < first_storable() {
            return Ok(CreateOutcome::StartOutOfRange);
        }
        if !state.accounts.contains(&licence.customer) {
            return Ok(CreateOutcome::CustomerNotFound);
        }
        let rec = LicenceRec {
            id: licence.id,
            customer: licence.customer,
            level: licence.level.clone(),
            start,
            months: licence.duration_months,
            end,
            paused_at: None,
            pause_reason: None,
            created_by: licence.created_by,
            created_at: self.clock.now(),
            is_active: true,
            cancelled_at: None,
            cancel_reason: None,
            cancel_comment: None,
            deleted_at: None,
            trial: false,
        };
        let row = self.row(&rec);
        self.insert_licence(&mut state, rec);
        Ok(CreateOutcome::Created(Box::new(row)))
    }

    async fn pause(&self, id: Uuid, reason: &str) -> Result<PauseOutcome, StepError> {
        let mut state = self.unit()?;
        let now = self.clock.now();
        let Some(index) = state.licences.iter().position(|l| l.id == id) else {
            return Ok(PauseOutcome::NotFound);
        };
        let l = &state.licences[index];
        if l.deleted_at.is_some() {
            return Ok(PauseOutcome::NotFound);
        }
        if l.cancelled_at.is_some() {
            return Ok(if self.is(Flaw::PauseCancelledIsNotFound) {
                PauseOutcome::NotFound
            } else {
                PauseOutcome::Cancelled
            });
        }
        if l.paused_at.is_some() && !self.is(Flaw::PauseOverwrites) {
            return Ok(PauseOutcome::NotFound);
        }
        let l = &mut state.licences[index];
        l.paused_at = Some(now);
        l.pause_reason = Some(reason.to_string());
        let l = l.clone();
        Ok(PauseOutcome::Paused(Box::new(self.row(&l))))
    }

    async fn unpause(&self, id: Uuid) -> Result<Option<LicenceRow>, StepError> {
        let mut state = self.unit()?;
        let Some(l) = state
            .licences
            .iter_mut()
            .find(|l| l.id == id && l.deleted_at.is_none() && l.paused_at.is_some())
        else {
            return Ok(None);
        };
        l.paused_at = None;
        l.pause_reason = None;
        let l = l.clone();
        Ok(Some(self.row(&l)))
    }

    async fn cancellation_state(&self, id: Uuid) -> Result<Option<bool>, RepoError> {
        let state = self.up()?;
        Ok(state
            .licences
            .iter()
            .find(|l| l.id == id && l.deleted_at.is_none())
            .map(|l| l.cancelled_at.is_some()))
    }

    async fn cancel(
        &self,
        id: Uuid,
        reason: &str,
        comment: Option<&str>,
    ) -> Result<CancelOutcome, StepError> {
        let mut state = self.unit()?;
        let now = self.clock.now();
        let Some(index) = state
            .licences
            .iter()
            .position(|l| l.id == id && l.deleted_at.is_none())
        else {
            return Ok(CancelOutcome::NotFound);
        };
        if state.licences[index].cancelled_at.is_some() && !self.is(Flaw::CancelOverwrites) {
            return Ok(CancelOutcome::AlreadyCancelled);
        }
        let l = &mut state.licences[index];
        l.cancelled_at = Some(now);
        l.cancel_reason = Some(reason.to_string());
        l.cancel_comment = comment.map(str::to_string);
        l.is_active = false;
        let l = l.clone();
        if !self.is(Flaw::CancelKeepsAssignments) {
            self.release_of_licence(&mut state, id);
        }
        Ok(CancelOutcome::Cancelled(Box::new(self.row(&l))))
    }

    async fn delete(&self, id: Uuid) -> Result<bool, StepError> {
        let mut state = self.unit()?;
        let now = self.clock.now();
        let Some(l) = state
            .licences
            .iter_mut()
            .find(|l| l.id == id && l.deleted_at.is_none())
        else {
            return Ok(false);
        };
        l.deleted_at = Some(now);
        if self.is(Flaw::DeleteClearsIsActive) {
            l.is_active = false;
        }
        if !self.is(Flaw::DeleteKeepsAssignments) {
            self.release_of_licence(&mut state, id);
        }
        Ok(true)
    }

    async fn issue(&self, request: &IssueLicence) -> Result<IssueOutcome, StepError> {
        let mut state = self.unit()?;
        let today = self.db_today();
        if request.start < first_storable() {
            if self.is(Flaw::IssueRefusedStillReleases) {
                for a in &mut state.assignments {
                    if a.server == request.server_id && a.deactivated.is_none() {
                        a.deactivated = Some(today);
                    }
                }
            }
            return Ok(IssueOutcome::StartOutOfRange);
        }
        if !state.servers.contains_key(&request.server_id) {
            return Ok(IssueOutcome::ServerNotFound);
        }
        if !state.accounts.contains(&request.customer) {
            if self.is(Flaw::IssueFailureKeepsRelease) {
                for a in &mut state.assignments {
                    if a.server == request.server_id && a.deactivated.is_none() {
                        a.deactivated = Some(today);
                    }
                }
            }
            return Err(StepError {
                step: Step::Write,
                error: RepoError::Reference {
                    constraint: Some("licenses_customer_id_fkey".to_string()),
                },
            });
        }
        let cluster = {
            let server = state.servers.get_mut(&request.server_id).expect("checked");
            if !self.is(Flaw::IssueNoActivation) {
                server.active = true;
            }
            server.cluster
        };
        for a in &mut state.assignments {
            if a.server == request.server_id
                && a.deactivated.is_none()
                && !(self.is(Flaw::IssueKeepsPending) && a.activates > today)
            {
                a.deactivated = Some(today);
            }
        }
        let rec = LicenceRec {
            id: request.licence_id,
            customer: request.customer,
            level: request.level.clone(),
            start: request.start,
            months: request.duration_months,
            end: request.end,
            paused_at: None,
            pause_reason: None,
            created_by: request.admin,
            created_at: self.clock.now(),
            is_active: true,
            cancelled_at: None,
            cancel_reason: None,
            cancel_comment: None,
            deleted_at: None,
            trial: false,
        };
        let row = self.row(&rec);
        let level = rec.level.clone();
        self.insert_licence(&mut state, rec);
        let seq = Self::next_sequence(&mut state);
        state.assignments.push(AssignmentRec {
            id: request.assignment_id,
            server: request.server_id,
            licence: request.licence_id,
            activates: if self.is(Flaw::IssueActivatesToday) {
                today
            } else {
                request.start
            },
            deactivated: None,
            seq,
        });
        if !self.is(Flaw::IssueNoAudit) {
            Self::audit_row(
                &mut state,
                cluster,
                audit_entry(
                    "LicenseIssue",
                    request.admin,
                    request.server_id,
                    vec![
                        ("license_id".to_string(), request.licence_id.to_string()),
                        ("level".to_string(), level),
                        (
                            "assignment_id".to_string(),
                            request.assignment_id.to_string(),
                        ),
                    ],
                    request.ip.clone(),
                ),
            );
        }
        Ok(IssueOutcome::Issued(Box::new(row)))
    }

    async fn assign(&self, request: &AssignLicence) -> Result<AssignOutcome, StepError> {
        let mut state = self.unit()?;
        let today = self.db_today();
        let Some(cluster) = state.servers.get(&request.server_id).map(|s| s.cluster) else {
            return Ok(AssignOutcome::ServerNotFound);
        };
        let release_all = |state: &mut State, keep: Option<Uuid>| {
            for a in &mut state.assignments {
                if a.server == request.server_id && a.deactivated.is_none() && Some(a.id) != keep {
                    a.deactivated = Some(today);
                }
            }
        };
        let Some(licence) = state
            .licences
            .iter()
            .find(|l| l.id == request.licence_id)
            .cloned()
        else {
            if self.is(Flaw::AssignRefusedStillReleases) {
                release_all(&mut state, None);
            }
            return Ok(AssignOutcome::LicenceNotFound);
        };
        let held_elsewhere = state.assignments.iter().any(|a| {
            a.licence == licence.id && a.deactivated.is_none() && a.server != request.server_id
        });
        if licence.trial && held_elsewhere && !self.is(Flaw::AssignTrialUnchecked) {
            return Ok(AssignOutcome::LicenceNotFound);
        }
        let seq = Self::next_sequence(&mut state);
        let new = AssignmentRec {
            id: request.assignment_id,
            server: request.server_id,
            licence: licence.id,
            activates: if self.is(Flaw::AssignActivatesTomorrow) {
                day_after(today, 1)
            } else {
                today
            },
            deactivated: None,
            seq,
        };
        let release = if self.is(Flaw::AssignAlwaysReleases) {
            true
        } else if self.is(Flaw::AssignNeverReleases) {
            false
        } else {
            self.in_force(&licence)
        };
        if release {
            release_all(&mut state, None);
        }
        state.assignments.push(new.clone());
        if !self.is(Flaw::AssignNoAudit) {
            Self::audit_row(
                &mut state,
                cluster,
                audit_entry(
                    "LicenseAssign",
                    request.caller,
                    request.server_id,
                    vec![
                        ("license_id".to_string(), licence.id.to_string()),
                        (
                            "assignment_id".to_string(),
                            request.assignment_id.to_string(),
                        ),
                    ],
                    request.ip.clone(),
                ),
            );
        }
        Ok(AssignOutcome::Assigned(Box::new(
            self.assignment_row(&state, &new),
        )))
    }

    async fn assignments(&self, server_id: Uuid) -> Result<Vec<AssignmentRow>, RepoError> {
        let state = self.up()?;
        let mut mine: Vec<&AssignmentRec> = state
            .assignments
            .iter()
            .filter(|a| a.server == server_id)
            .collect();
        // the activation day, newest first; the rows of one day newest made first (the adapter's tie-break `created_at DESC`)
        mine.sort_by(|a, b| b.activates.cmp(&a.activates).then(b.seq.cmp(&a.seq)));
        if self.is(Flaw::ListOldestFirst) {
            mine.reverse();
        }
        Ok(mine
            .into_iter()
            .map(|a| self.assignment_row(&state, a))
            .collect())
    }

    async fn log(
        &self,
        server_id: Uuid,
        from: Option<Day>,
        to: Option<Day>,
    ) -> Result<Vec<LogRow>, StepError> {
        let state = self.up().map_err(|error| StepError {
            step: Step::Probe,
            error,
        })?;
        let Some(table) = &state.log else {
            return Ok(Vec::new());
        };
        let Some(server) = state.servers.get(&server_id) else {
            return Ok(Vec::new());
        };
        let mut rows: Vec<&LogRec> = table.iter().filter(|r| r.server == server_id).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.date));
        if self.is(Flaw::LogOldestFirst) {
            rows.reverse();
        }
        let (rows, limit): (Vec<&LogRec>, Option<usize>) = match (from, to) {
            (Some(f), Some(t)) => (
                rows.into_iter()
                    .filter(|r| r.date >= f && r.date <= t)
                    .collect(),
                None,
            ),
            (Some(f), None) => (
                rows.into_iter().filter(|r| r.date >= f).collect(),
                if self.is(Flaw::LogFromIsLimited) {
                    Some(90)
                } else {
                    None
                },
            ),
            (None, Some(t)) if self.is(Flaw::LogToAloneBounds) => {
                (rows.into_iter().filter(|r| r.date <= t).collect(), Some(90))
            }
            _ => (rows, Some(90)),
        };
        Ok(rows
            .into_iter()
            .take(limit.unwrap_or(usize::MAX))
            .enumerate()
            .map(|(i, r)| LogRow {
                id: counter_id(0x109, i + 1),
                server_id,
                server_name: server.name.clone(),
                license_id: r.licence,
                date: r.date,
                level: r.level.clone(),
            })
            .collect())
    }
}

#[async_trait]
impl LicenceFixture for InMemoryLicences {
    async fn today(&self) -> Day {
        self.db_today()
    }

    async fn account(&self) -> Uuid {
        let id = self.id(0x101);
        self.lock().accounts.insert(id);
        id
    }

    async fn server(&self) -> ServerRef {
        let cluster = self.id(0x102);
        let server = self.id(0x103);
        self.lock().servers.insert(
            server,
            ServerRec {
                cluster,
                active: false,
                name: format!("server-{server}"),
            },
        );
        ServerRef { cluster, server }
    }

    async fn licence(&self, spec: LicenceSpec) -> Uuid {
        let id = self.id(0x104);
        let today = self.db_today();
        let now = self.clock.now();
        let rec = LicenceRec {
            id,
            customer: spec.customer,
            level: spec.level.to_string(),
            start: day_after(today, spec.start),
            months: 12,
            end: day_after(today, spec.end),
            paused_at: spec.paused.then_some(now),
            pause_reason: spec.paused.then(|| "planted".to_string()),
            created_by: spec.customer,
            created_at: now,
            is_active: !spec.cancelled,
            cancelled_at: spec.cancelled.then_some(now),
            cancel_reason: spec.cancelled.then(|| "planted".to_string()),
            cancel_comment: None,
            deleted_at: spec.deleted.then_some(now),
            trial: spec.trial,
        };
        let mut state = self.lock();
        self.insert_licence(&mut state, rec);
        id
    }

    async fn assignment(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
    ) -> Uuid {
        let id = self.id(0x105);
        let today = self.db_today();
        let mut state = self.lock();
        let seq = Self::next_sequence(&mut state);
        state.assignments.push(AssignmentRec {
            id,
            server,
            licence,
            activates: day_after(today, activates),
            deactivated: deactivated.map(|d| day_after(today, d)),
            seq,
        });
        id
    }

    async fn held(&self, server: Uuid) -> Vec<HeldAssignment> {
        let today = self.db_today();
        let offset = |d: Day| datetime::days_between(d, today);
        let state = self.lock();
        let mut rows: Vec<&AssignmentRec> = state
            .assignments
            .iter()
            .filter(|a| a.server == server)
            .collect();
        rows.sort_by(|a, b| a.activates.cmp(&b.activates).then(a.id.cmp(&b.id)));
        rows.into_iter()
            .map(|a| HeldAssignment {
                id: a.id,
                licence: a.licence,
                activates: offset(a.activates),
                deactivated: a.deactivated.map(offset),
            })
            .collect()
    }

    async fn marks(&self, licence: Uuid) -> Option<LicenceMarks> {
        let state = self.lock();
        state
            .licences
            .iter()
            .find(|l| l.id == licence)
            .map(|l| LicenceMarks {
                is_active: l.is_active,
                paused: l.paused_at.is_some(),
                cancelled: l.cancelled_at.is_some(),
                deleted: l.deleted_at.is_some(),
                pause_reason: l.pause_reason.clone(),
            })
    }

    async fn audit_of(&self, cluster: Uuid) -> Vec<AuditEntry> {
        self.lock()
            .audit
            .iter()
            .filter(|a| a.cluster == cluster)
            .map(|a| a.entry.clone())
            .collect()
    }

    async fn ingest_active(&self, server: Uuid) -> bool {
        self.lock().servers.get(&server).is_some_and(|s| s.active)
    }

    async fn remove_server(&self, server: Uuid) {
        let mut state = self.lock();
        state.servers.remove(&server);
        state.assignments.retain(|a| a.server != server);
    }

    async fn legacy_log(&self, rows: &[(Uuid, Option<Uuid>, i64, &'static str)]) {
        let today = self.db_today();
        let mut state = self.lock();
        let table = state.log.get_or_insert_with(Vec::new);
        for (server, licence, offset, level) in rows {
            table.push(LogRec {
                server: *server,
                licence: *licence,
                date: day_after(today, *offset),
                level: (*level).to_string(),
            });
        }
    }
}

/// The audit row of a licence write on a server (`Server` is the resource type of both).
fn audit_entry(
    action: &str,
    actor: Uuid,
    server: Uuid,
    mut metadata: Vec<(String, String)>,
    ip: Option<String>,
) -> AuditEntry {
    metadata.sort();
    AuditEntry {
        action: action.to_string(),
        actor,
        resource_type: "Server".to_string(),
        resource: Some(server),
        metadata,
        ip,
    }
}
