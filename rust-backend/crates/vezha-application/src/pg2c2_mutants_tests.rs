//! VEZHA-35 PG2c-2: the contract of the new facts of the access port (`server_paused`, `server_licences`,
//! `licence_of_server_owner`) and of the directory's `server_owner` is only worth as much as its power to turn RED. Each test here
//! breaks ONE line of one of them in a wrapper of the double (everything else is the double) and asserts that the suite fails, and
//! names the line it fails on. A flaw the suite lets through is a hole in the suite, and the Postgres adapter (which runs the same
//! suite) would be free to have it.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::{self, Day};
use vezha_domain::policy::LicenceFacts;

use crate::cluster_access::{ClusterAccess, ClusterOwner};
use crate::clusters::{ClusterDirectory, ServerOwner};
use crate::testing::{
    AccessFixture, ClusterFixture, InMemoryClusters, LicenceSpec, block_on,
    port_contract_cluster_access, port_contract_cluster_directory_servers,
};
use crate::{NotWired, Ports, RepoError};

fn panic_text(run: impl FnOnce()) -> Option<String> {
    let caught = catch_unwind(AssertUnwindSafe(run)).err()?;
    let text = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()));
    Some(text.unwrap_or_default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    // -- server_paused
    /// a paused server is read as not paused (a gate that read this would open a session on it)
    PausedIsNeverTrue,
    /// an unknown server is "not paused" (the gate would not answer the 404)
    UnknownServerIsNotPaused,
    /// the first answer for a server is kept for good
    PauseIsRemembered,
    /// one paused server pauses them all
    OnePausedPausesAll,
    // -- server_licences
    /// the assignments come oldest activation first
    OldestFirst,
    /// for the same activation the assignment made FIRST comes first
    TiesFirstMadeFirst,
    /// a paused or deleted licence is left out of the facts (the port judges)
    JudgesTheMarks,
    /// a server with no assignment holds empty facts instead of none
    NoAssignmentIsEmptyFacts,
    /// the facts of every server, whichever is asked
    EveryServersAssignments,
    /// the date is the first day of the first licence, not the database's today
    WrongToday,
    /// the level is folded to lower case
    LevelIsFolded,
    /// a deactivated assignment reads as active
    DeactivatedIsIgnored,
    /// no flaw: the wrapper behaves as the double (the contract must pass it)
    Unbroken,
    /// an id that is no server holds the facts of the first server
    UnknownServerHoldsFacts,
    // -- licence_of_server_owner
    /// every licence is the owner's
    AlwaysTheOwners,
    /// no licence is the owner's
    NeverTheOwners,
    /// a licence that is not there is "not the owner's" (the gate would not tell it from someone else's)
    UnknownLicenceIsNotTheOwners,
    /// a cluster that changed hands is not seen
    OwnerIsRemembered,
    /// the comparison is with the cluster of the FIRST server, not of the one asked
    FirstServersOwner,
    // -- server_owner
    /// the owner is the id of the cluster
    ServerOwnerIsTheCluster,
    /// an unknown server has an owner
    UnknownServerHasAnOwner,
    /// the owner is remembered
    ServerOwnerIsRemembered,
    /// a move of the server is not seen
    MoveIsNotSeen,
    // -- account_standing (PG2c-3)
    /// every account is live (a blocked, deleted or paused account would be let in)
    AccountAlwaysActive,
    /// a paused account is read as live
    PausedReadsActive,
    /// the stored platform-admin flag is never read as set
    AdminFlagDropped,
    /// every account is a platform admin
    EveryoneIsAdmin,
    /// an id that names no account is a live account
    UnknownAccountIsLive,
    /// the first answer for an account is kept for good
    AccountIsRemembered,
    /// every account answers as the first account asked about
    FirstAccountForEveryone,
    /// the id of a cluster is a live account
    ClusterIdIsAnAccount,
    /// the marks are classified blocked-before-deleted (the domain's rule is the other way round)
    BlockedBeforeDeleted,
}

struct Broken {
    inner: InMemoryClusters,
    flaw: Flaw,
    first_account: Mutex<HashMap<Uuid, OwnerStanding>>,
    pinned_account: Mutex<Option<Uuid>>,
    first_pause: Mutex<HashMap<Uuid, Option<bool>>>,
    first_owner: Mutex<HashMap<Uuid, ServerOwner>>,
    first_licence_owner: Mutex<HashMap<(Uuid, Uuid), Option<bool>>>,
    last_found: Mutex<Option<Uuid>>,
    pinned_server: Mutex<Option<Uuid>>,
    first_cluster_of: Mutex<HashMap<Uuid, Uuid>>,
}

impl Broken {
    fn new(flaw: Flaw) -> Self {
        Broken {
            inner: InMemoryClusters::new(),
            flaw,
            first_account: Mutex::default(),
            pinned_account: Mutex::default(),
            first_pause: Mutex::default(),
            first_owner: Mutex::default(),
            first_licence_owner: Mutex::default(),
            last_found: Mutex::default(),
            pinned_server: Mutex::default(),
            first_cluster_of: Mutex::default(),
        }
    }
}

#[async_trait]
impl ClusterAccess for Broken {
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        ClusterAccess::owner(&self.inner, cluster).await
    }

    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        self.inner.member_role(cluster, user).await
    }

    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        self.inner.holds_grant(cluster, user).await
    }

    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.inner.server_cluster(server).await
    }

    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, RepoError> {
        let found = self.inner.server_paused(server).await?;
        Ok(match (self.flaw, found) {
            (Flaw::PausedIsNeverTrue, Some(_)) => Some(false),
            (Flaw::UnknownServerIsNotPaused, None) => Some(false),
            (Flaw::PauseIsRemembered, found) => *self
                .first_pause
                .lock()
                .unwrap()
                .entry(server)
                .or_insert(found),
            (Flaw::OnePausedPausesAll, Some(false)) => {
                // any server of the world that is paused pauses this one
                let paused_somewhere = self
                    .first_cluster_of
                    .lock()
                    .unwrap()
                    .keys()
                    .any(|other| block_on(self.inner.server_paused(*other)) == Ok(Some(true)));
                Some(paused_somewhere)
            }
            (_, found) => found,
        })
    }

    async fn server_licences(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        let is_a_server = self.inner.server_cluster(server).await?.is_some();
        let asked = match self.flaw {
            // the last server that held anything stands in for every server
            Flaw::EveryServersAssignments => self.last_found.lock().unwrap().unwrap_or(server),
            // ... and, for an id that is no server, the facts of that last server
            Flaw::UnknownServerHoldsFacts if !is_a_server => {
                self.last_found.lock().unwrap().unwrap_or(server)
            }
            _ => server,
        };
        let found = self.inner.server_licences(asked).await?;
        Ok(match (self.flaw, found) {
            (Flaw::OldestFirst, Some(mut facts)) => {
                facts.assignments.reverse();
                Some(facts)
            }
            (Flaw::TiesFirstMadeFirst, Some(mut facts)) => {
                // within one activation date, reverse the run
                let mut out: Vec<vezha_domain::licence_resolver::Assignment> = Vec::new();
                let mut run: Vec<vezha_domain::licence_resolver::Assignment> = Vec::new();
                for a in facts.assignments.drain(..) {
                    if run.last().is_some_and(|l| l.activates_at != a.activates_at) {
                        run.reverse();
                        out.append(&mut run);
                    }
                    run.push(a);
                }
                run.reverse();
                out.append(&mut run);
                facts.assignments = out;
                Some(facts)
            }
            (Flaw::JudgesTheMarks, Some(mut facts)) => {
                facts.assignments.retain(|a| !a.paused && !a.deleted);
                Some(facts)
            }
            (Flaw::NoAssignmentIsEmptyFacts, None) => Some(LicenceFacts {
                judged_on: self.inner.today(),
                assignments: Vec::new(),
            }),
            (Flaw::WrongToday, Some(mut facts)) => {
                if let Some(first) = facts.assignments.first() {
                    facts.judged_on = first.start_date;
                }
                Some(facts)
            }
            (Flaw::LevelIsFolded, Some(mut facts)) => {
                for a in &mut facts.assignments {
                    a.level = a.level.to_ascii_lowercase();
                }
                Some(facts)
            }
            (Flaw::DeactivatedIsIgnored, Some(mut facts)) => {
                for a in &mut facts.assignments {
                    a.deactivated = false;
                }
                Some(facts)
            }
            (Flaw::Unbroken, found) => found,
            (_, found) => {
                if found.is_some() {
                    *self.last_found.lock().unwrap() = Some(asked);
                }
                found
            }
        })
    }

    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        let found = self.inner.licence_of_server_owner(server, licence).await?;
        Ok(match (self.flaw, found) {
            (Flaw::AlwaysTheOwners, Some(_)) => Some(true),
            (Flaw::NeverTheOwners, Some(_)) => Some(false),
            (Flaw::UnknownLicenceIsNotTheOwners, None) => Some(false),
            (Flaw::OwnerIsRemembered, found) => *self
                .first_licence_owner
                .lock()
                .unwrap()
                .entry((server, licence))
                .or_insert(found),
            (Flaw::FirstServersOwner, Some(_)) => {
                let first = *self.pinned_server.lock().unwrap().get_or_insert(server);
                self.inner.licence_of_server_owner(first, licence).await?
            }
            (_, found) => found,
        })
    }

    async fn account_standing(&self, user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        let found = self.inner.account_standing(user).await?;
        Ok(match (self.flaw, found) {
            (Flaw::AccountAlwaysActive, Some(mut account)) => {
                account.state = OwnerState::Active;
                Some(account)
            }
            (Flaw::PausedReadsActive, Some(mut account))
                if account.state == OwnerState::PlatformPaused =>
            {
                account.state = OwnerState::Active;
                Some(account)
            }
            (Flaw::AdminFlagDropped, Some(mut account)) => {
                account.is_admin = false;
                Some(account)
            }
            (Flaw::EveryoneIsAdmin, Some(mut account)) => {
                account.is_admin = true;
                Some(account)
            }
            (Flaw::UnknownAccountIsLive, None) => Some(OwnerStanding {
                state: OwnerState::Active,
                is_admin: false,
            }),
            (Flaw::AccountIsRemembered, Some(found)) => Some(
                *self
                    .first_account
                    .lock()
                    .unwrap()
                    .entry(user)
                    .or_insert(found),
            ),
            (Flaw::FirstAccountForEveryone, Some(_)) => {
                let first = *self.pinned_account.lock().unwrap().get_or_insert(user);
                self.inner.account_standing(first).await?
            }
            (Flaw::ClusterIdIsAnAccount, None) if self.inner.contains(user) => {
                Some(OwnerStanding {
                    state: OwnerState::Active,
                    is_admin: false,
                })
            }
            (_, found) => found,
        })
    }
}

#[async_trait]
impl ClusterDirectory for Broken {
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        ClusterDirectory::owner(&self.inner, cluster).await
    }

    async fn server_owner(&self, server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        let found = ClusterDirectory::server_owner(&self.inner, server).await?;
        Ok(match (self.flaw, found) {
            (Flaw::ServerOwnerIsTheCluster, Some(mut s)) => {
                s.owner = s.cluster;
                Some(s)
            }
            (Flaw::UnknownServerHasAnOwner, None) => Some(ServerOwner {
                cluster: Uuid::nil(),
                owner: Uuid::nil(),
            }),
            (Flaw::ServerOwnerIsRemembered, Some(found)) => Some(
                *self
                    .first_owner
                    .lock()
                    .unwrap()
                    .entry(server)
                    .or_insert(found),
            ),
            (Flaw::MoveIsNotSeen, Some(mut found)) => {
                let first = *self
                    .first_cluster_of
                    .lock()
                    .unwrap()
                    .entry(server)
                    .or_insert(found.cluster);
                found.cluster = first;
                Some(found)
            }
            (_, found) => found,
        })
    }
}

#[async_trait]
impl ClusterFixture for Broken {
    async fn id(&self) -> Uuid {
        self.inner.id().await
    }

    async fn user(&self) -> Uuid {
        self.inner.user().await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        self.inner.cluster(owner).await
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        self.inner.full_cluster(owner).await
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        self.inner.change_owner(cluster, owner).await;
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.inner.remove_cluster(cluster).await;
    }
}

#[async_trait]
impl AccessFixture for Broken {
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.inner.set_member(cluster, user, role);
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        self.inner.remove_member(cluster, user);
    }

    async fn set_standing(&self, user: Uuid, state: vezha_domain::access::OwnerState) {
        self.inner.set_standing(user, state);
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        if self.flaw == Flaw::BlockedBeforeDeleted {
            // the flawed classification of a port that reads the marks wrongly: blocked wins over deleted
            let state = if blocked {
                OwnerState::Blocked
            } else if deleted {
                OwnerState::Deleted
            } else if paused {
                OwnerState::PlatformPaused
            } else {
                OwnerState::Active
            };
            self.inner.set_standing(user, state);
            return;
        }
        AccessFixture::set_marks(&self.inner, user, deleted, blocked, paused).await;
    }

    async fn set_stored_admin(&self, user: Uuid, admin: bool) {
        self.inner.set_stored_admin(user, admin);
    }

    async fn grants_table(&self, present: bool) {
        self.inner.set_grants_table(present);
    }

    async fn grant(&self, cluster: Uuid, user: Uuid) {
        self.inner.grant(cluster, user);
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        let server = self.inner.new_server(cluster);
        self.first_cluster_of
            .lock()
            .unwrap()
            .insert(server, cluster);
        server
    }

    async fn move_server(&self, server: Uuid, cluster: Uuid) {
        self.inner.move_server(server, cluster);
    }

    async fn remove_server(&self, server: Uuid) {
        self.inner.remove_server(server);
    }

    async fn pause_server(&self, server: Uuid, paused: bool) {
        self.inner.set_server_paused(server, paused);
    }

    async fn today(&self) -> Day {
        self.inner.today()
    }

    async fn licence(&self, customer: Uuid, spec: &LicenceSpec) -> Uuid {
        self.inner.new_licence(customer, spec.clone())
    }

    async fn change_licence(&self, licence: Uuid, spec: &LicenceSpec) {
        self.inner.set_licence(licence, spec.clone());
    }

    async fn assign(&self, server: Uuid, licence: Uuid, activates_at: Day) -> Uuid {
        self.inner.assign_licence(server, licence, activates_at)
    }

    async fn deactivate(&self, assignment: Uuid) {
        self.inner.deactivate_assignment(assignment);
    }

    async fn remove_licence(&self, licence: Uuid) {
        self.inner.remove_licence(licence);
    }
}

fn red_access(flaw: Flaw) -> String {
    let broken = Broken::new(flaw);
    panic_text(|| block_on(port_contract_cluster_access(&broken, &broken)))
        .unwrap_or_else(|| panic!("the access contract must turn red on {flaw:?}"))
}

fn red_directory(flaw: Flaw) -> String {
    let broken = Broken::new(flaw);
    panic_text(|| block_on(port_contract_cluster_directory_servers(&broken, &broken)))
        .unwrap_or_else(|| panic!("the directory contract must turn red on {flaw:?}"))
}

#[test]
fn the_contract_is_red_on_a_pause_that_is_not_read() {
    assert!(red_access(Flaw::PausedIsNeverTrue).contains("paused server is read as paused"));
    assert!(red_access(Flaw::UnknownServerIsNotPaused).contains("has no pause"));
    assert!(red_access(Flaw::PauseIsRemembered).contains("paused server is read as paused"));
    assert!(red_access(Flaw::OnePausedPausesAll).contains("the pause is the server's own"));
}

#[test]
fn the_contract_is_red_on_licence_facts_in_the_wrong_order_or_judged_by_the_port() {
    assert!(red_access(Flaw::OldestFirst).contains("newest activation first"));
    assert!(red_access(Flaw::TiesFirstMadeFirst).contains("made LATER first"));
    assert!(red_access(Flaw::JudgesTheMarks).contains("is read with that fact"));
    assert!(red_access(Flaw::LevelIsFolded).contains("as stored"));
    assert!(red_access(Flaw::DeactivatedIsIgnored).contains("deactivated"));
}

#[test]
fn the_contract_is_red_on_licence_facts_of_the_wrong_server_or_date_or_none() {
    assert!(red_access(Flaw::NoAssignmentIsEmptyFacts).contains("holds no licence facts"));
    assert!(red_access(Flaw::EveryServersAssignments).contains("the server's own"));
    assert!(red_access(Flaw::WrongToday).contains("DATABASE's today"));
    // (the id of a server that is gone is "an id that is no server": the first lookups of the contract come before any assignment
    // exists, so it is the removal at its end that the flaw meets)
    assert!(red_access(Flaw::UnknownServerHoldsFacts).contains("go with their server"));
}

#[test]
fn the_contract_is_red_on_a_licence_that_is_the_owners_when_it_is_not_and_the_other_way() {
    assert!(red_access(Flaw::AlwaysTheOwners).contains("another customer's licence is not"));
    assert!(red_access(Flaw::NeverTheOwners).contains("licence of the maker"));
    assert!(red_access(Flaw::UnknownLicenceIsNotTheOwners).contains("nothing to compare"));
    assert!(red_access(Flaw::OwnerIsRemembered).contains("changed hands"));
    assert!(red_access(Flaw::FirstServersOwner).contains("THAT server"));
}

#[test]
fn the_contract_is_red_on_a_server_owner_that_is_wrong_stale_or_not_there() {
    assert!(red_directory(Flaw::ServerOwnerIsTheCluster).contains("owned by that cluster's maker"));
    assert!(red_directory(Flaw::UnknownServerHasAnOwner).contains("no server has no owner"));
    assert!(red_directory(Flaw::ServerOwnerIsRemembered).contains("changed hands"));
    assert!(red_directory(Flaw::MoveIsNotSeen).contains("moved is read in its new cluster"));
}

/// VEZHA-35 PG2c-3: the contract of `account_standing` turns red on every flaw of a port that would let a blocked, deleted or paused
/// account through, forget the stored platform-admin flag, hand it to everyone, remember an answer, or find an account where there is none.
#[test]
fn the_contract_is_red_on_an_account_standing_that_is_wrong() {
    assert!(red_access(Flaw::AccountAlwaysActive).contains("next call says so"));
    assert!(red_access(Flaw::PausedReadsActive).contains("is PlatformPaused"));
    assert!(red_access(Flaw::AdminFlagDropped).contains("read as an admin"));
    assert!(red_access(Flaw::EveryoneIsAdmin).contains("live and not a platform admin"));
    assert!(red_access(Flaw::UnknownAccountIsLive).contains("has no standing"));
    assert!(red_access(Flaw::AccountIsRemembered).contains("next call says so"));
    assert!(red_access(Flaw::FirstAccountForEveryone).contains("another account is not touched"));
    assert!(red_access(Flaw::ClusterIdIsAnAccount).contains("has no standing"));
    assert!(red_access(Flaw::BlockedBeforeDeleted).contains("reads as Deleted"));
}

/// The deleted licence flaw is the one the double cannot show on its own (it removes the assignments with the licence): the suite
/// passes a flaw-free wrapper, which is what makes the other tests worth their reds.
#[test]
fn the_contract_passes_on_the_unbroken_wrapper_and_on_the_double_behind_ports() {
    let unbroken = Broken::new(Flaw::Unbroken);
    block_on(port_contract_cluster_access(&unbroken, &unbroken));
    block_on(port_contract_cluster_directory_servers(
        &unbroken, &unbroken,
    ));
    let doubles = crate::testing::Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_cluster_access(
        ports.cluster_access.as_ref(),
        doubles.clusters.as_ref(),
    ));
    block_on(port_contract_cluster_directory_servers(
        ports.clusters.as_ref(),
        doubles.clusters.as_ref(),
    ));
}

#[test]
fn the_unwired_ports_name_the_new_operations() {
    let ports = Ports::unwired(std::sync::Arc::new(crate::testing::ManualClock::at_unix(0)));
    let wired = |port, operation| RepoError::NotWired(NotWired { port, operation });
    assert_eq!(
        block_on(ports.cluster_access.server_paused(Uuid::nil())),
        Err(wired("cluster_access", "server_paused"))
    );
    assert_eq!(
        block_on(ports.cluster_access.server_licences(Uuid::nil())),
        Err(wired("cluster_access", "server_licences"))
    );
    assert_eq!(
        block_on(
            ports
                .cluster_access
                .licence_of_server_owner(Uuid::nil(), Uuid::nil())
        ),
        Err(wired("cluster_access", "licence_of_server_owner"))
    );
    assert_eq!(
        block_on(ports.clusters.server_owner(Uuid::nil())),
        Err(wired("cluster_directory", "server_owner"))
    );
    assert_eq!(
        block_on(ports.cluster_access.account_standing(Uuid::nil())),
        Err(wired("cluster_access", "account_standing"))
    );
}

#[test]
fn a_scripted_failure_fails_the_new_calls_and_is_never_an_answer() {
    let clusters = InMemoryClusters::new();
    let owner = block_on(clusters.user());
    let cluster = block_on(clusters.cluster(owner));
    let server = clusters.new_server(cluster);
    let day = |t: &str| datetime::parse_day(t).expect("a day");
    let licence = clusters.new_licence(
        owner,
        LicenceSpec::new("Total", day("2020-01-01"), day("2099-12-31")),
    );
    clusters.assign_licence(server, licence, day("2020-01-01"));
    clusters.set_server_paused(server, true);
    // healthy first, so that the failure below is not a failure of the setup
    assert_eq!(block_on(clusters.server_paused(server)), Ok(Some(true)));
    assert!(matches!(
        block_on(clusters.server_licences(server)),
        Ok(Some(_))
    ));
    assert_eq!(
        block_on(clusters.licence_of_server_owner(server, licence)),
        Ok(Some(true))
    );
    assert!(matches!(
        block_on(ClusterDirectory::server_owner(&clusters, server)),
        Ok(Some(_))
    ));
    clusters.fail_with(Some(RepoError::Unavailable("down".into())));
    assert!(matches!(
        block_on(clusters.server_paused(server)),
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        block_on(clusters.server_licences(server)),
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        block_on(clusters.licence_of_server_owner(server, licence)),
        Err(RepoError::Unavailable(_))
    ));
    assert!(matches!(
        block_on(ClusterDirectory::server_owner(&clusters, server)),
        Err(RepoError::Unavailable(_))
    ));
    // (PG2c-3) a scripted failure is never a standing, live or missing
    assert!(matches!(
        block_on(clusters.account_standing(owner)),
        Err(RepoError::Unavailable(_))
    ));
}
