//! The cluster directory port (VEZHA-35 PG2a): the contract suite on the double, the "not wired" answer, the scripted failure of
//! the double, the registry the favourites double shares with it, and (the part that matters) proof that the contract suite turns
//! RED against an implementation that breaks a line of it: the wrong user, a stale answer, a deleted cluster that is still there,
//! a cluster that is not there that has an owner, a row of one shape that is unknown, an answer handed to the wrong caller.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use uuid::Uuid;

use crate::clusters::ClusterDirectory;
use crate::favorites::{CreateOutcome, NewProcessFavorite, ProcessFavorites};
use crate::testing::{
    ClusterFixture, Doubles, FavoritesFixture, InMemoryClusters, InMemoryFavorites, ManualClock,
    block_on, port_contract_cluster_directory,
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
    block_on(port_contract_cluster_directory(&clusters, &clusters));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_cluster_directory(
        ports.clusters.as_ref(),
        doubles.clusters.as_ref(),
    ));
}

#[test]
fn the_unwired_directory_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    assert_eq!(
        block_on(ports.clusters.owner(Uuid::nil())),
        Err(RepoError::NotWired(NotWired {
            port: "cluster_directory",
            operation: "owner",
        }))
    );
}

#[test]
fn a_scripted_failure_fails_the_call_and_changes_nothing() {
    let clusters = InMemoryClusters::new();
    block_on(async {
        let owner = clusters.user().await;
        let cluster = clusters.cluster(owner).await;
        clusters.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(
            clusters.owner(cluster).await,
            Err(RepoError::Unavailable(_))
        ));
        clusters.fail_with(None);
        assert_eq!(clusters.owner(cluster).await, Ok(Some(owner)));
    });
}

/// One table, two ports: the favourites double and the directory double read the SAME clusters. A cluster the directory knows
/// takes a favourite; one the favourites fixture removes is gone for the directory; one that was never made is neither.
#[test]
fn the_favourites_double_and_the_directory_double_share_their_clusters() {
    let doubles = Doubles::new();
    block_on(async {
        let owner = doubles.favorites.user().await;
        let new_favorite = |cluster| NewProcessFavorite {
            id: Uuid::from_u128(77),
            user_id: owner,
            cluster_id: cluster,
            cmdline_pattern: "p".into(),
            display_name: "n".into(),
        };

        // made through the directory's fixture, used through the favourites port
        let cluster = doubles.clusters.cluster(owner).await;
        assert!(matches!(
            doubles.favorites.create(new_favorite(cluster), None).await,
            Ok(CreateOutcome::Created(_))
        ));
        // made through the favourites fixture, read through the directory
        let other = doubles.favorites.cluster(owner).await;
        assert_eq!(doubles.clusters.owner(other).await, Ok(Some(owner)));
        // removed through the favourites fixture, gone for the directory (and its favourite with it)
        doubles.favorites.remove_cluster(cluster).await;
        assert_eq!(doubles.clusters.owner(cluster).await, Ok(None));
        assert_eq!(doubles.favorites.stored(), 0);
        // never made: a foreign key refuses it, the directory has no owner for it
        let nobody = doubles.clusters.id().await;
        assert!(matches!(
            doubles.favorites.create(new_favorite(nobody), None).await,
            Err(RepoError::Reference { .. })
        ));
        assert_eq!(doubles.clusters.owner(nobody).await, Ok(None));
        // ids of the two fixtures never meet: the favourites fixture's clusters and the directory's are all different
        let mut seen = std::collections::HashSet::new();
        for _ in 0..5 {
            assert!(seen.insert(doubles.favorites.cluster(owner).await));
            assert!(seen.insert(doubles.clusters.cluster(owner).await));
        }
    });
    // a favourites double over a registry of its own does not see the clusters of another
    let alone = InMemoryFavorites::new(Arc::new(ManualClock::at_unix(0)));
    block_on(async {
        let owner = alone.user().await;
        let cluster = alone.cluster(owner).await;
        assert_eq!(alone.clusters().owner(cluster).await, Ok(Some(owner)));
        assert_eq!(doubles.clusters.owner(cluster).await, Ok(None));
    });
}

// -- the contract turns red on a broken implementation ------------------------------------------------------------------------

/// What the broken implementation gets wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    /// Answers the id of the cluster, not of its owner.
    ReturnsTheCluster,
    /// Answers the owner of the FIRST cluster it ever saw, whichever is asked.
    AlwaysTheFirstOwner,
    /// A cluster that is not there has an owner (the nil user).
    UnknownHasAnOwner,
    /// Remembers the first answer for a cluster for good.
    Remembers,
    /// A deleted cluster is still there.
    DeletedStaysKnown,
    /// A cluster whose optional columns are empty is unknown (a NULL column read as "no row").
    BareIsUnknown,
    /// A cluster whose optional columns are filled has no owner.
    FullHasNoOwner,
    /// In a crowd every caller gets the answer of the NEXT cluster.
    CrowdMixesAnswers,
    /// A hand-over is not seen: the owner stays the first one.
    HandOverIsIgnored,
    /// The id of an owner is accepted as the id of a cluster.
    OwnersAreClusters,
}

struct Flawed {
    inner: InMemoryClusters,
    flaw: Flaw,
    /// the first owner each cluster had
    first: Mutex<HashMap<Uuid, Uuid>>,
    /// the owner of the first cluster ever made (for `AlwaysTheFirstOwner`)
    first_ever: Mutex<Option<Uuid>>,
    /// the clusters made through `cluster`, as bare
    bare: Mutex<Vec<Uuid>>,
    /// the clusters made through `full_cluster`
    full: Mutex<Vec<Uuid>>,
    /// the clusters the fixture removed
    removed: Mutex<Vec<Uuid>>,
    /// the owners that exist (for `OwnersAreClusters`)
    users: Mutex<Vec<Uuid>>,
    /// the cluster the last call asked about (for `CrowdMixesAnswers`: a slot shared by every caller)
    slot: Mutex<Option<Uuid>>,
}

impl Flawed {
    fn new(flaw: Flaw) -> Self {
        Flawed {
            inner: InMemoryClusters::new(),
            flaw,
            first: Mutex::default(),
            first_ever: Mutex::default(),
            bare: Mutex::default(),
            full: Mutex::default(),
            removed: Mutex::default(),
            users: Mutex::default(),
            slot: Mutex::default(),
        }
    }

    fn is(&self, flaw: Flaw) -> bool {
        self.flaw == flaw
    }
}

#[async_trait]
impl ClusterDirectory for Flawed {
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        if self.is(Flaw::ReturnsTheCluster) {
            return Ok(self.inner.owner(cluster).await?.map(|_| cluster));
        }
        if self.is(Flaw::DeletedStaysKnown) && self.removed.lock().unwrap().contains(&cluster) {
            return Ok(self.first.lock().unwrap().get(&cluster).copied());
        }
        if self.is(Flaw::BareIsUnknown) && self.bare.lock().unwrap().contains(&cluster) {
            return Ok(None);
        }
        if self.is(Flaw::FullHasNoOwner) && self.full.lock().unwrap().contains(&cluster) {
            return Ok(None);
        }
        if self.is(Flaw::OwnersAreClusters) && self.users.lock().unwrap().contains(&cluster) {
            return Ok(Some(cluster));
        }
        if self.is(Flaw::CrowdMixesAnswers) {
            // writes the question into a slot every caller shares, gives the others a turn, then answers the slot: right for a caller
            // that is alone, wrong for a crowd
            *self.slot.lock().unwrap() = Some(cluster);
            crate::testing::yield_now().await;
            let asked = (*self.slot.lock().unwrap()).unwrap_or(cluster);
            return self.inner.owner(asked).await;
        }
        let owner = self.inner.owner(cluster).await?;
        match (self.flaw, owner) {
            (Flaw::UnknownHasAnOwner, None) => Ok(Some(Uuid::nil())),
            (Flaw::AlwaysTheFirstOwner, Some(_)) => {
                Ok((*self.first_ever.lock().unwrap()).or(owner))
            }
            (Flaw::Remembers, Some(current)) => {
                let mut first = self.first.lock().unwrap();
                Ok(Some(*first.entry(cluster).or_insert(current)))
            }
            (Flaw::HandOverIsIgnored, Some(_)) => {
                Ok(self.first.lock().unwrap().get(&cluster).copied().or(owner))
            }
            _ => Ok(owner),
        }
    }

    // (PG2c-2: `server_owner` is broken by `pg2c2_mutants_tests`, not here)
    async fn server_owner(
        &self,
        server: Uuid,
    ) -> Result<Option<crate::clusters::ServerOwner>, RepoError> {
        self.inner.server_owner(server).await
    }
}

#[async_trait]
impl ClusterFixture for Flawed {
    async fn id(&self) -> Uuid {
        self.inner.id().await
    }

    async fn user(&self) -> Uuid {
        let user = self.inner.user().await;
        self.users.lock().unwrap().push(user);
        user
    }

    async fn cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.inner.cluster(owner).await;
        self.bare.lock().unwrap().push(cluster);
        self.first.lock().unwrap().insert(cluster, owner);
        self.first_ever.lock().unwrap().get_or_insert(owner);
        cluster
    }

    async fn full_cluster(&self, owner: Uuid) -> Uuid {
        let cluster = self.inner.full_cluster(owner).await;
        self.full.lock().unwrap().push(cluster);
        self.first.lock().unwrap().insert(cluster, owner);
        cluster
    }

    async fn change_owner(&self, cluster: Uuid, owner: Uuid) {
        self.inner.change_owner(cluster, owner).await;
    }

    async fn remove_cluster(&self, cluster: Uuid) {
        self.removed.lock().unwrap().push(cluster);
        self.inner.remove_cluster(cluster).await;
    }
}

fn red(flaw: Flaw) -> String {
    let flawed = Flawed::new(flaw);
    panic_text(|| block_on(port_contract_cluster_directory(&flawed, &flawed)))
        .unwrap_or_else(|| panic!("the contract suite must turn red on {flaw:?}"))
}

#[test]
fn the_contract_is_red_on_the_wrong_user() {
    for flaw in [
        Flaw::ReturnsTheCluster,
        Flaw::AlwaysTheFirstOwner,
        Flaw::OwnersAreClusters,
    ] {
        let text = red(flaw);
        assert!(text.contains("cluster directory"), "{flaw:?}: {text}");
    }
    assert!(
        red(Flaw::ReturnsTheCluster).contains("owner of a cluster is the user it was made for")
    );
    assert!(red(Flaw::AlwaysTheFirstOwner).contains("each cluster has its own owner"));
    assert!(red(Flaw::OwnersAreClusters).contains("not of the owner"));
}

#[test]
fn the_contract_is_red_on_a_cluster_that_is_not_there_but_has_an_owner() {
    assert!(red(Flaw::UnknownHasAnOwner).contains("no cluster, no owner"));
}

#[test]
fn the_contract_is_red_on_a_stale_answer_and_a_hand_over_that_is_not_seen() {
    assert!(red(Flaw::Remembers).contains("new owner at once"));
    assert!(red(Flaw::HandOverIsIgnored).contains("new owner at once"));
}

#[test]
fn the_contract_is_red_on_a_deleted_cluster_that_is_still_there() {
    assert!(red(Flaw::DeletedStaysKnown).contains("deleted cluster has no owner"));
}

#[test]
fn the_contract_is_red_on_a_row_of_one_shape_that_is_unknown() {
    // (every cluster the earlier checks make is a bare one: the very first lookup is red, before the check of the two shapes)
    assert!(red(Flaw::BareIsUnknown).contains("cluster directory"));
    assert!(red(Flaw::FullHasNoOwner).contains("optional columns are all filled"));
}

#[test]
fn the_contract_is_red_on_an_answer_that_goes_to_the_wrong_caller_of_a_crowd() {
    assert!(red(Flaw::CrowdMixesAnswers).contains("in a crowd"));
}
