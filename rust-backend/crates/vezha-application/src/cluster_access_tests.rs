//! The cluster access port (VEZHA-35 PG2b): the contract suite on the double, the "not wired" answers, the scripted failure of the
//! double, the registry the directory shares with it, and (the part that matters) proof that the contract suite turns RED against an
//! implementation that breaks a line of it: a role of the wrong user or cluster, a stale standing, a member row that outlives its
//! cluster, a grant that is nobody's, a missing legacy table that is an error, an answer handed to the wrong caller of a crowd.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerState;

use crate::cluster_access::{ClusterAccess, ClusterOwner};
use crate::clusters::ClusterDirectory;
use crate::testing::{
    AccessFixture, ClusterFixture, Doubles, FavoritesFixture, InMemoryClusters, ManualClock,
    block_on, port_contract_cluster_access,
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

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let clusters = InMemoryClusters::new();
    block_on(port_contract_cluster_access(&clusters, &clusters));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_cluster_access(
        ports.cluster_access.as_ref(),
        doubles.clusters.as_ref(),
    ));
}

#[test]
fn the_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let wired = |operation| {
        RepoError::NotWired(NotWired {
            port: "cluster_access",
            operation,
        })
    };
    assert_eq!(
        block_on(ports.cluster_access.owner(Uuid::nil())),
        Err(wired("owner"))
    );
    assert_eq!(
        block_on(ports.cluster_access.member_role(Uuid::nil(), Uuid::nil())),
        Err(wired("member_role"))
    );
    assert_eq!(
        block_on(ports.cluster_access.holds_grant(Uuid::nil(), Uuid::nil())),
        Err(wired("holds_grant"))
    );
    // (PG2c-1 QA: the fourth fact. An unwired port that answered "no such server" survived: a gate of a build that wired nothing
    // would then answer the 404 of an unknown server instead of failing as not wired.)
    assert_eq!(
        block_on(ports.cluster_access.server_cluster(Uuid::nil())),
        Err(wired("server_cluster"))
    );
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let clusters = InMemoryClusters::new();
    block_on(async {
        let owner = clusters.user().await;
        let cluster = clusters.cluster(owner).await;
        clusters.set_member(cluster, owner, "Admin");
        clusters.set_grants_table(true);
        clusters.grant(cluster, owner);
        clusters.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(
            ClusterAccess::owner(&clusters, cluster).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            clusters.member_role(cluster, owner).await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            clusters.holds_grant(cluster, owner).await,
            Err(RepoError::Unavailable(_))
        ));
        // (PG2c-1 QA: the fourth fact; a double that answered "no such server" for a scripted failure survived)
        let server = clusters.new_server(cluster);
        clusters.fail_with(None);
        assert_eq!(clusters.server_cluster(server).await, Ok(Some(cluster)));
        clusters.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(
            clusters.server_cluster(server).await,
            Err(RepoError::Unavailable(_))
        ));
        clusters.fail_with(None);
        assert_eq!(
            ClusterAccess::owner(&clusters, cluster)
                .await
                .unwrap()
                .map(|o| o.id),
            Some(owner)
        );
        assert_eq!(
            clusters
                .member_role(cluster, owner)
                .await
                .unwrap()
                .as_deref(),
            Some("Admin")
        );
        assert_eq!(clusters.holds_grant(cluster, owner).await, Ok(true));
    });
}

/// One registry, three ports: the directory and the access port read the SAME clusters. A cluster the directory has is a cluster the
/// access port has, with the same owner, and a cluster that is gone is gone for both.
#[test]
fn the_directory_and_the_access_port_share_their_clusters() {
    let doubles = Doubles::new();
    block_on(async {
        let owner = doubles.clusters.user().await;
        let cluster = doubles.clusters.cluster(owner).await;
        assert_eq!(
            ClusterDirectory::owner(doubles.clusters.as_ref(), cluster).await,
            Ok(Some(owner))
        );
        assert_eq!(
            ClusterAccess::owner(doubles.clusters.as_ref(), cluster)
                .await
                .unwrap(),
            Some(ClusterOwner {
                id: owner,
                state: OwnerState::Active,
            })
        );
        doubles.clusters.set_standing(owner, OwnerState::Deleted);
        assert_eq!(
            ClusterAccess::owner(doubles.clusters.as_ref(), cluster)
                .await
                .unwrap()
                .unwrap()
                .state,
            OwnerState::Deleted,
            "the mark is the account's: every cluster of the owner reads it"
        );
        // the favourites double reads the same registry: the favourites fixture's cluster is the directory's
        let other = doubles.favorites.cluster(owner).await;
        assert_eq!(
            ClusterAccess::owner(doubles.clusters.as_ref(), other)
                .await
                .unwrap()
                .map(|o| o.id),
            Some(owner)
        );
        doubles.clusters.remove(cluster);
        assert_eq!(
            ClusterDirectory::owner(doubles.clusters.as_ref(), cluster).await,
            Ok(None)
        );
        assert_eq!(
            ClusterAccess::owner(doubles.clusters.as_ref(), cluster)
                .await
                .unwrap(),
            None
        );
    });
}

/// A grants table that is dropped and made again is EMPTY (a real table is), and a row cannot be added to a table that is not there.
#[test]
fn the_legacy_table_of_the_double_behaves_like_a_table() {
    let clusters = InMemoryClusters::new();
    block_on(async {
        let (owner, holder) = (clusters.user().await, clusters.user().await);
        let cluster = clusters.cluster(owner).await;
        assert_eq!(clusters.holds_grant(cluster, holder).await, Ok(false));
        clusters.set_grants_table(true);
        clusters.grant(cluster, holder);
        assert_eq!(clusters.holds_grant(cluster, holder).await, Ok(true));
        clusters.set_grants_table(false);
        assert_eq!(clusters.holds_grant(cluster, holder).await, Ok(false));
        clusters.set_grants_table(true);
        assert_eq!(
            clusters.holds_grant(cluster, holder).await,
            Ok(false),
            "the table made again is empty"
        );
    });
    let panicked = panic_text(|| {
        let clusters = InMemoryClusters::new();
        clusters.grant(Uuid::nil(), Uuid::nil());
    });
    assert!(panicked.is_some_and(|t| t.contains("not there")));
}

// -- the contract turns red on a broken implementation ------------------------------------------------------------------------

/// What the broken implementation gets wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    /// The owner is the cluster's id.
    OwnerIsTheCluster,
    /// A cluster that is not there has an owner.
    UnknownHasAnOwner,
    /// The standing is remembered from the first read.
    StandingIsRemembered,
    /// The standing of the MEMBER hides the cluster (the wrong account is read).
    MembersMarksCount,
    /// Every account is active whatever its marks.
    AlwaysActive,
    /// A role of any cluster is a role of every cluster.
    RoleIgnoresTheCluster,
    /// The owner has a member row of "Admin".
    OwnerIsAMember,
    /// The role is folded to the case the application writes it in.
    RoleIsFolded,
    /// A member row outlives the deletion of its cluster.
    MemberRowsSurviveTheCluster,
    /// A user with no row has the role of "Viewer".
    EveryoneIsAViewer,
    /// A grant of one holder is every user's.
    GrantsAreEveryones,
    /// A deployment without the legacy table is an error.
    MissingTableIsAnError,
    /// A grant outlives its table.
    GrantsSurviveTheTable,
    /// A grant of one cluster is the holder's on every cluster.
    GrantIgnoresTheCluster,
    /// In a crowd the answers go to the next caller.
    CrowdMixesAnswers,
    /// A server's cluster is the server's own id.
    ServerIsItsOwnCluster,
    /// A server that is not there belongs to a cluster.
    UnknownServerHasACluster,
    /// The id of a cluster (or of a user) answers as a server of itself.
    AClusterIdIsAServer,
    /// The cluster of a server is remembered from the first read (a move is not seen).
    AMoveIsNotSeen,
    /// A server outlives its cluster.
    ServersSurviveTheirCluster,
    /// A server that was deleted is still in its cluster.
    ADeletedServerIsStillThere,
    /// In a crowd the cluster of one server is answered to the next caller.
    ServerCrowdMixesAnswers,
}

struct Flawed {
    inner: InMemoryClusters,
    flaw: Flaw,
    /// cluster -> the standing the first read gave
    first_standing: Mutex<HashMap<Uuid, OwnerState>>,
    /// the clusters the fixture removed (and the member rows they had)
    removed: Mutex<Vec<Uuid>>,
    /// every member row ever set
    ever: Mutex<HashMap<(Uuid, Uuid), String>>,
    /// every grant ever made, kept past the table
    grants_ever: Mutex<Vec<(Uuid, Uuid)>>,
    /// the members whose account is marked (for `MembersMarksCount`)
    marked_members: Mutex<Vec<Uuid>>,
    /// the owners of the clusters
    owners: Mutex<HashMap<Uuid, Uuid>>,
    table: Mutex<bool>,
    slot: Mutex<Option<(Uuid, Uuid)>>,
    /// every server ever added, with the cluster it was added to
    servers_ever: Mutex<HashMap<Uuid, Uuid>>,
    /// the servers the fixture deleted
    servers_deleted: Mutex<Vec<Uuid>>,
    /// server -> the cluster the first read gave
    first_server: Mutex<HashMap<Uuid, Option<Uuid>>>,
}

impl Flawed {
    fn new(flaw: Flaw) -> Self {
        Flawed {
            inner: InMemoryClusters::new(),
            flaw,
            first_standing: Mutex::default(),
            removed: Mutex::default(),
            ever: Mutex::default(),
            grants_ever: Mutex::default(),
            marked_members: Mutex::default(),
            owners: Mutex::default(),
            table: Mutex::new(false),
            slot: Mutex::default(),
            servers_ever: Mutex::default(),
            servers_deleted: Mutex::default(),
            first_server: Mutex::default(),
        }
    }

    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == flaw
    }
}

#[async_trait]
impl ClusterAccess for Flawed {
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        let found = ClusterAccess::owner(&self.inner, cluster).await?;
        match (self.flaw, found) {
            (Flaw::UnknownHasAnOwner, None) => Ok(Some(ClusterOwner {
                id: Uuid::nil(),
                state: OwnerState::Active,
            })),
            (Flaw::OwnerIsTheCluster, Some(mut owner)) => {
                owner.id = cluster;
                Ok(Some(owner))
            }
            (Flaw::StandingIsRemembered, Some(mut owner)) => {
                let mut first = self.first_standing.lock().unwrap();
                owner.state = *first.entry(cluster).or_insert(owner.state);
                Ok(Some(owner))
            }
            (Flaw::AlwaysActive, Some(mut owner)) => {
                owner.state = OwnerState::Active;
                Ok(Some(owner))
            }
            (Flaw::MembersMarksCount, Some(mut owner)) => {
                if !self.marked_members.lock().unwrap().is_empty()
                    && self.ever.lock().unwrap().keys().any(|(of, user)| {
                        *of == cluster && self.marked_members.lock().unwrap().contains(user)
                    })
                {
                    owner.state = OwnerState::Deleted;
                }
                Ok(Some(owner))
            }
            (Flaw::CrowdMixesAnswers, found) => {
                // writes the question into a slot every caller shares, gives the others a turn, then answers the slot
                *self.slot.lock().unwrap() = Some((cluster, Uuid::nil()));
                crate::testing::yield_now().await;
                let asked = self.slot.lock().unwrap().map_or(cluster, |(c, _)| c);
                if asked == cluster {
                    Ok(found)
                } else {
                    ClusterAccess::owner(&self.inner, asked).await
                }
            }
            (_, found) => Ok(found),
        }
    }

    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        if self.is(Flaw::RoleIgnoresTheCluster)
            && let Some(role) = self.inner.member_role(cluster, user).await?.or_else(|| {
                // a user with no row HERE has the role of any row of his
                self.ever
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|((_, member), _)| *member == user)
                    .map(|(_, role)| role.clone())
            })
        {
            return Ok(Some(role));
        }
        if self.is(Flaw::OwnerIsAMember) && self.owners.lock().unwrap().get(&cluster) == Some(&user)
        {
            return Ok(Some("Admin".into()));
        }
        if self.is(Flaw::MemberRowsSurviveTheCluster)
            && self.removed.lock().unwrap().contains(&cluster)
        {
            return Ok(self.ever.lock().unwrap().get(&(cluster, user)).cloned());
        }
        let found = self.inner.member_role(cluster, user).await?;
        match (self.flaw, found) {
            (Flaw::RoleIsFolded, Some(role)) => Ok(Some(
                role.chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c.to_ascii_lowercase()
                        }
                    })
                    .collect(),
            )),
            (Flaw::EveryoneIsAViewer, None) => Ok(Some("Viewer".into())),
            (Flaw::CrowdMixesAnswers, found) => {
                *self.slot.lock().unwrap() = Some((cluster, user));
                crate::testing::yield_now().await;
                let (asked_cluster, asked_user) =
                    self.slot.lock().unwrap().unwrap_or((cluster, user));
                if (asked_cluster, asked_user) == (cluster, user) {
                    Ok(found)
                } else {
                    self.inner.member_role(asked_cluster, asked_user).await
                }
            }
            (_, found) => Ok(found),
        }
    }

    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        let table = *self.table.lock().unwrap();
        if self.is(Flaw::MissingTableIsAnError) && !table {
            return Err(RepoError::Internal("sqlstate 42P01".into()));
        }
        if self.is(Flaw::GrantsSurviveTheTable) {
            return Ok(self.grants_ever.lock().unwrap().contains(&(cluster, user)));
        }
        if self.is(Flaw::GrantsAreEveryones) {
            return Ok(table
                && self
                    .grants_ever
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(c, _)| *c == cluster));
        }
        if self.is(Flaw::GrantIgnoresTheCluster) {
            return Ok(table
                && self
                    .grants_ever
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(_, u)| *u == user));
        }
        self.inner.holds_grant(cluster, user).await
    }

    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, RepoError> {
        let found = self.inner.server_cluster(server).await?;
        match (self.flaw, found) {
            (Flaw::ServerIsItsOwnCluster, Some(_)) => Ok(Some(server)),
            (Flaw::UnknownServerHasACluster, None) => Ok(Some(Uuid::nil())),
            (Flaw::AClusterIdIsAServer, None)
                if self.owners.lock().unwrap().contains_key(&server) =>
            {
                Ok(Some(server))
            }
            (Flaw::AClusterIdIsAServer, None)
                if self.owners.lock().unwrap().values().any(|o| *o == server) =>
            {
                Ok(Some(server))
            }
            (Flaw::AMoveIsNotSeen, found) => Ok(*self
                .first_server
                .lock()
                .unwrap()
                .entry(server)
                .or_insert(found)),
            (Flaw::ServersSurviveTheirCluster, None) => {
                let cluster = self.servers_ever.lock().unwrap().get(&server).copied();
                Ok(cluster.filter(|c| self.removed.lock().unwrap().contains(c)))
            }
            (Flaw::ADeletedServerIsStillThere, None) => {
                Ok(self.servers_ever.lock().unwrap().get(&server).copied())
            }
            (Flaw::ServerCrowdMixesAnswers, found) => {
                *self.slot.lock().unwrap() = Some((server, Uuid::nil()));
                crate::testing::yield_now().await;
                let asked = self.slot.lock().unwrap().map_or(server, |(s, _)| s);
                if asked == server {
                    Ok(found)
                } else {
                    self.inner.server_cluster(asked).await
                }
            }
            (_, found) => Ok(found),
        }
    }

    // (PG2c-2: the three new facts are broken by `pg2c2_mutants_tests`, not here: this wrapper delegates them)
    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, RepoError> {
        self.inner.server_paused(server).await
    }

    async fn server_licences(
        &self,
        server: Uuid,
    ) -> Result<Option<vezha_domain::policy::LicenceFacts>, RepoError> {
        self.inner.server_licences(server).await
    }

    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        self.inner.licence_of_server_owner(server, licence).await
    }

    async fn account_standing(
        &self,
        user: Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
        self.inner.account_standing(user).await
    }
}

#[async_trait]
impl ClusterFixture for Flawed {
    async fn id(&self) -> Uuid {
        self.inner.id().await
    }

    async fn user(&self) -> Uuid {
        self.inner.user().await
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.inner.cluster(owner).await;
        self.owners.lock().unwrap().insert(cluster, owner);
        cluster
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.inner.full_cluster(owner).await;
        self.owners.lock().unwrap().insert(cluster, owner);
        cluster
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        self.owners.lock().unwrap().insert(cluster, owner);
        self.inner.change_owner(cluster, owner).await;
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.removed.lock().unwrap().push(cluster);
        self.inner.remove_cluster(cluster).await;
    }
}

#[async_trait]
impl AccessFixture for Flawed {
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str) {
        self.ever
            .lock()
            .unwrap()
            .insert((cluster, user), role.to_string());
        self.inner.set_member(cluster, user, role);
    }

    async fn remove_member(&self, cluster: Uuid, user: Uuid) {
        self.ever.lock().unwrap().remove(&(cluster, user));
        self.inner.remove_member(cluster, user);
    }

    async fn set_standing(&self, user: Uuid, state: OwnerState) {
        if state != OwnerState::Active {
            self.marked_members.lock().unwrap().push(user);
        }
        self.inner.set_standing(user, state);
    }

    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool) {
        AccessFixture::set_marks(&self.inner, user, deleted, blocked, paused).await;
    }

    async fn set_stored_admin(&self, user: Uuid, admin: bool) {
        self.inner.set_stored_admin(user, admin);
    }

    async fn grants_table(&self, present: bool) {
        *self.table.lock().unwrap() = present;
        self.inner.set_grants_table(present);
    }

    async fn grant(&self, cluster: Uuid, user: Uuid) {
        self.grants_ever.lock().unwrap().push((cluster, user));
        self.inner.grant(cluster, user);
    }

    async fn server(&self, cluster: Uuid) -> Uuid {
        let server = self.inner.new_server(cluster);
        self.servers_ever.lock().unwrap().insert(server, cluster);
        server
    }

    async fn move_server(&self, server: Uuid, cluster: Uuid) {
        self.servers_ever.lock().unwrap().insert(server, cluster);
        self.inner.move_server(server, cluster);
    }

    async fn remove_server(&self, server: Uuid) {
        self.servers_deleted.lock().unwrap().push(server);
        self.inner.remove_server(server);
    }

    async fn pause_server(&self, server: Uuid, paused: bool) {
        self.inner.set_server_paused(server, paused);
    }

    async fn today(&self) -> vezha_domain::datetime::Day {
        self.inner.today()
    }

    async fn licence(&self, customer: Uuid, spec: &crate::testing::LicenceSpec) -> Uuid {
        self.inner.new_licence(customer, spec.clone())
    }

    async fn change_licence(&self, licence: Uuid, spec: &crate::testing::LicenceSpec) {
        self.inner.set_licence(licence, spec.clone());
    }

    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates_at: vezha_domain::datetime::Day,
    ) -> Uuid {
        self.inner.assign_licence(server, licence, activates_at)
    }

    async fn deactivate(&self, assignment: Uuid) {
        self.inner.deactivate_assignment(assignment);
    }

    async fn remove_licence(&self, licence: Uuid) {
        self.inner.remove_licence(licence);
    }
}

fn red(flaw: Flaw) -> String {
    let flawed = Flawed::new(flaw);
    panic_text(|| block_on(port_contract_cluster_access(&flawed, &flawed)))
        .unwrap_or_else(|| panic!("the contract suite must turn red on {flaw:?}"))
}

#[test]
fn the_contract_is_red_on_the_wrong_owner_or_an_owner_that_is_not_there() {
    assert!(red(Flaw::OwnerIsTheCluster).contains("the user it was made for"));
    assert!(red(Flaw::UnknownHasAnOwner).contains("no cluster, no owner"));
}

#[test]
fn the_contract_is_red_on_a_standing_that_is_stale_ignored_or_the_wrong_accounts() {
    assert!(red(Flaw::StandingIsRemembered).contains("the next call says so"));
    assert!(red(Flaw::AlwaysActive).contains("the next call says so"));
    assert!(red(Flaw::MembersMarksCount).contains("a deleted member does not hide the cluster"));
}

#[test]
fn the_contract_is_red_on_a_role_of_the_wrong_cluster_user_or_text() {
    assert!(red(Flaw::RoleIgnoresTheCluster).contains("no cluster, no role"));
    assert!(red(Flaw::OwnerIsAMember).contains("the owner has no member row"));
    assert!(red(Flaw::RoleIsFolded).contains("the case it was stored in"));
    assert!(red(Flaw::EveryoneIsAViewer).contains("no member row has no role"));
    assert!(red(Flaw::MemberRowsSurviveTheCluster).contains("go with their cluster"));
}

#[test]
fn the_contract_is_red_on_a_grant_that_is_nobodys_or_everybodys_or_outlives_its_table() {
    assert!(red(Flaw::MissingTableIsAnError).contains("holds_grant failed"));
    assert!(red(Flaw::GrantsSurviveTheTable).contains("went with the table"));
    assert!(red(Flaw::GrantsAreEveryones).contains("a grant is the holder's"));
    assert!(red(Flaw::GrantIgnoresTheCluster).contains("a grant is for ONE cluster"));
}

#[test]
fn the_contract_is_red_on_an_answer_that_goes_to_the_wrong_caller_of_a_crowd() {
    assert!(red(Flaw::CrowdMixesAnswers).contains("in a crowd"));
}

#[test]
fn the_contract_is_red_on_a_server_in_the_wrong_cluster_or_one_that_is_not_there() {
    assert!(red(Flaw::ServerIsItsOwnCluster).contains("each to its own"));
    assert!(red(Flaw::UnknownServerHasACluster).contains("no server, no cluster"));
    assert!(red(Flaw::AClusterIdIsAServer).contains("is no server"));
    assert!(red(Flaw::AMoveIsNotSeen).contains("moved is read in its new cluster at once"));
    assert!(red(Flaw::ServersSurviveTheirCluster).contains("go with their cluster"));
    assert!(red(Flaw::ADeletedServerIsStillThere).contains("a deleted server has no cluster"));
    assert!(red(Flaw::ServerCrowdMixesAnswers).contains("in a crowd"));
}
