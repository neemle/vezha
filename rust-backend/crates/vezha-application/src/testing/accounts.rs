//! The accounts double (VEZHA-29 S-RAW-11): the rules of the port over plain collections, as a small database of its own: accounts (one
//! row per e-mail, one per id), the legacy `users` / `customers` tables (absent until a fixture makes them), clusters, memberships and
//! invitations. `fail_with` scripts a failing store. The double plays the [`AccountFixture`] of the contract suite for itself.
//!
//! **Plants.** [`Flaw`] switches a rule off, one at a time ([`InMemoryAccounts::with_flaw`]); `accounts_tests.rs` runs the whole contract
//! on each and asserts that it goes red naming the rule.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Timestamp;
use vezha_domain::entities::User;

use super::clock::ManualClock;
use super::contract_accounts::{AccountFixture, AccountSpec, LegacyUser, StoredAccount};
use super::favorites::counter_id;
use crate::accounts::{AcceptFailure, Accounts, Granted, ProvisionError, ProvisionStep};
use crate::clock::Clock;
use crate::repo::RepoError;

/// A rule of the double that a plant switches off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    /// `by_email` compares in any case.
    EmailIgnoresCase,
    /// `set_admin_flag` writes a deleted account too.
    AdminFlagWritesDeleted,
    /// `provision` of an e-mail that is there overwrites the password and the flag too.
    ProvisionOverwritesAll,
    /// `provision` with another account's id takes that account over (the id wins, the e-mail is rewritten).
    ProvisionStealsTheId,
    /// `legacy_by_email` compares exactly.
    LegacyIsCaseSensitive,
    /// `legacy_by_email` answers the e-mail as stored.
    LegacyEmailNotLowered,
    /// `accept_invitations` grants an `Owner` invitation.
    AcceptGrantsOwner,
    /// `accept_invitations` replaces a higher role by the invited one.
    AcceptLowersRole,
    /// `accept_invitations` never raises a lower role.
    AcceptNeverRaises,
    /// `accept_invitations` leaves the invitations it granted.
    AcceptKeepsInvitations,
    /// `accept_invitations` accepts for a blocked account.
    AcceptForBlocked,
    /// `accept_invitations` also consumes the invitations it did not grant.
    AcceptConsumesTheRest,
    /// `accept_invitations` compares the e-mail exactly.
    AcceptIsCaseSensitive,
}

#[derive(Clone)]
struct Invite {
    id: Uuid,
    cluster: Uuid,
    email: String,
    role: String,
    seq: usize,
}

#[derive(Default)]
struct State {
    users: Vec<User>,
    legacy: Option<Vec<LegacyUser>>,
    members: HashMap<(Uuid, Uuid), String>,
    invites: Vec<Invite>,
    failing: Option<RepoError>,
    issued: usize,
}

/// The in-memory accounts.
pub struct InMemoryAccounts {
    clock: Arc<ManualClock>,
    flaw: Option<Flaw>,
    state: Mutex<State>,
}

fn rank(role: &str) -> u8 {
    match role {
        "Owner" => 1,
        "Admin" => 2,
        "Manager" => 3,
        "Viewer" => 4,
        _ => 9,
    }
}

impl InMemoryAccounts {
    /// An empty store.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        InMemoryAccounts {
            clock,
            flaw: None,
            state: Mutex::new(State::default()),
        }
    }

    /// The same store with one rule switched off (a plant of the contract suite).
    pub fn with_flaw(clock: Arc<ManualClock>, flaw: Flaw) -> Self {
        InMemoryAccounts {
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

    fn id(&self, kind: u64) -> Uuid {
        let mut state = self.lock();
        state.issued += 1;
        counter_id(kind, state.issued)
    }

    fn same_email(&self, stored: &str, asked: &str) -> bool {
        if self.is(Flaw::EmailIgnoresCase) {
            stored.eq_ignore_ascii_case(asked)
        } else {
            stored == asked
        }
    }
}

#[async_trait]
impl Accounts for InMemoryAccounts {
    async fn by_email(&self, email: &str) -> Result<Option<User>, RepoError> {
        let state = self.up()?;
        Ok(state
            .users
            .iter()
            .find(|u| self.same_email(&u.email, email))
            .cloned())
    }

    async fn by_id(&self, id: Uuid) -> Result<Option<User>, RepoError> {
        let state = self.up()?;
        Ok(state.users.iter().find(|u| u.id == id).cloned())
    }

    async fn legacy_by_email(&self, email: &str) -> Result<Option<User>, RepoError> {
        let state = self.up()?;
        let Some(table) = &state.legacy else {
            return Ok(None);
        };
        let wanted = email.to_lowercase();
        Ok(table
            .iter()
            .find(|row| {
                if self.is(Flaw::LegacyIsCaseSensitive) {
                    row.email == email
                } else {
                    row.email.to_lowercase() == wanted
                }
            })
            .map(|row| User {
                id: row.id,
                email: if self.is(Flaw::LegacyEmailNotLowered) {
                    row.email.clone()
                } else {
                    row.email.to_lowercase()
                },
                password: row.password_hash.clone(),
                name: row.name.clone(),
                is_admin: row.admin,
                created_at: self.clock.now(),
                license_level: row.level.clone(),
                license_expires_at: None,
                platform_paused: row.paused,
                ip_mismatch_policy: "Allow".to_string(),
                blocked_at: None,
                deleted_at: None,
            }))
    }

    async fn set_admin_flag(&self, id: Uuid, is_admin: bool) -> Result<(), RepoError> {
        let mut state = self.up()?;
        if let Some(u) = state.users.iter_mut().find(|u| {
            u.id == id && (u.deleted_at.is_none() || self.is(Flaw::AdminFlagWritesDeleted))
        }) {
            u.is_admin = is_admin;
        }
        Ok(())
    }

    async fn provision(&self, user: &User) -> Result<Option<User>, ProvisionError> {
        let mut state = self.up().map_err(|error| ProvisionError {
            step: ProvisionStep::Upsert,
            error,
        })?;
        if let Some(existing) = state.users.iter_mut().find(|u| u.email == user.email) {
            existing.name = user.name.clone();
            if self.is(Flaw::ProvisionOverwritesAll) {
                existing.password = user.password.clone();
                existing.is_admin = user.is_admin;
            }
        } else if let Some(owner) = state.users.iter_mut().find(|u| u.id == user.id) {
            if self.is(Flaw::ProvisionStealsTheId) {
                owner.email = user.email.clone();
                owner.name = user.name.clone();
            } else {
                // the unique violation of the primary key, once, then again
                return Err(ProvisionError {
                    step: ProvisionStep::Upsert,
                    error: RepoError::Conflict {
                        constraint: Some("app_users_pkey".to_string()),
                    },
                });
            }
        } else {
            state.users.push(user.clone());
        }
        Ok(state.users.iter().find(|u| u.email == user.email).cloned())
    }

    async fn accept_invitations(
        &self,
        user: Uuid,
        email: &str,
    ) -> Result<Vec<Granted>, AcceptFailure> {
        let mut state = self.up().map_err(|_| AcceptFailure { sqlstate: None })?;
        let live = state.users.iter().any(|u| {
            u.id == user
                && (self.is(Flaw::AcceptForBlocked) || u.blocked_at.is_none())
                && u.deleted_at.is_none()
        });
        if !live {
            return Ok(Vec::new());
        }
        let wanted = email.to_lowercase();
        let grantable = |role: &str| {
            matches!(role, "Admin" | "Manager" | "Viewer")
                || (self.is(Flaw::AcceptGrantsOwner) && role == "Owner")
        };
        let read: Vec<Invite> = state
            .invites
            .iter()
            .filter(|i| {
                let same = if self.is(Flaw::AcceptIsCaseSensitive) {
                    i.email == email
                } else {
                    i.email.to_lowercase() == wanted
                };
                same && grantable(&i.role)
            })
            .cloned()
            .collect();
        // one per cluster: the highest role, then the oldest, then the lowest id
        let mut chosen: HashMap<Uuid, Invite> = HashMap::new();
        for invite in &read {
            let better = match chosen.get(&invite.cluster) {
                None => true,
                Some(held) => {
                    (rank(&invite.role), invite.seq, invite.id)
                        < (rank(&held.role), held.seq, held.id)
                }
            };
            if better {
                chosen.insert(invite.cluster, invite.clone());
            }
        }
        let mut granted = Vec::new();
        let mut clusters: Vec<Uuid> = chosen.keys().copied().collect();
        clusters.sort();
        for cluster in clusters {
            let invite = &chosen[&cluster];
            let key = (cluster, user);
            let role = match state.members.get(&key) {
                None => invite.role.clone(),
                Some(held) => {
                    let replace = if self.is(Flaw::AcceptLowersRole) {
                        true
                    } else if self.is(Flaw::AcceptNeverRaises) {
                        false
                    } else {
                        rank(&invite.role) < rank(held)
                    };
                    if replace {
                        invite.role.clone()
                    } else {
                        held.clone()
                    }
                }
            };
            state.members.insert(key, role.clone());
            granted.push(Granted {
                cluster_id: cluster,
                role,
            });
        }
        if !self.is(Flaw::AcceptKeepsInvitations) {
            let consumed: Vec<Uuid> = if self.is(Flaw::AcceptConsumesTheRest) {
                state
                    .invites
                    .iter()
                    .filter(|i| i.email.to_lowercase() == wanted)
                    .map(|i| i.id)
                    .collect()
            } else {
                read.iter().map(|i| i.id).collect()
            };
            state.invites.retain(|i| !consumed.contains(&i.id));
        }
        Ok(granted)
    }
}

#[async_trait]
impl AccountFixture for InMemoryAccounts {
    async fn now(&self) -> Timestamp {
        self.clock.now()
    }

    async fn fresh_id(&self) -> Uuid {
        self.id(0x201)
    }

    async fn account(&self, spec: AccountSpec) -> Uuid {
        let id = self.id(0x202);
        let now = self.clock.now();
        self.lock().users.push(User {
            id,
            email: spec.email,
            password: "oidc:x".to_string(),
            name: spec.name,
            is_admin: spec.admin,
            created_at: now,
            license_level: "Total".to_string(),
            license_expires_at: None,
            platform_paused: false,
            ip_mismatch_policy: "Allow".to_string(),
            blocked_at: spec.blocked.then_some(now),
            deleted_at: spec.deleted.then_some(now),
        });
        id
    }

    async fn stored(&self, id: Uuid) -> Option<StoredAccount> {
        self.lock()
            .users
            .iter()
            .find(|u| u.id == id)
            .map(|u| StoredAccount {
                email: u.email.clone(),
                name: u.name.clone(),
                password: u.password.clone(),
                is_admin: u.is_admin,
                deleted: u.deleted_at.is_some(),
            })
    }

    async fn cluster(&self) -> Uuid {
        self.id(0x203)
    }

    async fn member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.lock()
            .members
            .insert((cluster, user), role.to_string());
    }

    async fn invite(&self, cluster: Uuid, email: &str, role: &str) -> Uuid {
        let id = self.id(0x204);
        let mut state = self.lock();
        let seq = state.invites.len() + 1;
        state.invites.push(Invite {
            id,
            cluster,
            email: email.to_string(),
            role: role.to_string(),
            seq,
        });
        id
    }

    async fn roles_of(&self, user: Uuid) -> Vec<(Uuid, String)> {
        let mut v: Vec<(Uuid, String)> = self
            .lock()
            .members
            .iter()
            .filter(|((_, u), _)| *u == user)
            .map(|((c, _), role)| (*c, role.clone()))
            .collect();
        v.sort();
        v
    }

    async fn pending_of(&self, lower_email: &str) -> Vec<(Uuid, String)> {
        let mut v: Vec<(Uuid, String)> = self
            .lock()
            .invites
            .iter()
            .filter(|i| i.email.to_lowercase() == lower_email)
            .map(|i| (i.cluster, i.role.clone()))
            .collect();
        v.sort();
        v
    }

    async fn legacy(&self, rows: &[LegacyUser]) {
        let mut state = self.lock();
        let table = state.legacy.get_or_insert_with(Vec::new);
        table.extend(rows.iter().cloned());
    }
}
