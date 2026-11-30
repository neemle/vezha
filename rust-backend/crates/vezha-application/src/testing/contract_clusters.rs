//! The contract suite of the cluster directory port (VEZHA-35 PG2a): `port_contract_cluster_directory(port, fixture)`, the checks
//! every implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres
//! adapter on a disposable database (the adapter's `tests/clusters_contract.rs`, database tier): a double and an adapter that
//! disagree on one line are a bug in one of them.
//!
//! The suite needs what a cluster points at (a user: a foreign key), a way to make clusters of the two shapes a row can have (every
//! optional column empty, every optional column filled), to hand a cluster to another user and to delete one. Those are the
//! [`ClusterFixture`], one per implementation: the double plays it for itself, the adapter's tests bring one over the real table.

use async_trait::async_trait;
use uuid::Uuid;

use super::exec::join_all;
use crate::clusters::ClusterDirectory;

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait ClusterFixture: Send + Sync {
    /// A fresh id (the port has no random source): never a cluster.
    async fn id(&self) -> Uuid;

    /// A user that exists, new on every call.
    async fn user(&self) -> Uuid;

    /// A cluster that exists, owned by `owner`, with every optional column empty (what the application's own insert leaves), new
    /// on every call.
    async fn cluster(&self, owner: Uuid) -> Uuid;

    /// A cluster that exists, owned by `owner`, with every optional column filled, new on every call.
    async fn full_cluster(&self, owner: Uuid) -> Uuid;

    /// Hands `cluster` to `owner`.
    async fn change_owner(&self, cluster: Uuid, owner: Uuid);

    /// Deletes the cluster the way the application does.
    async fn remove_cluster(&self, cluster: Uuid);
}

async fn owner_of(port: &dyn ClusterDirectory, cluster: Uuid) -> Option<Uuid> {
    port.owner(cluster)
        .await
        .unwrap_or_else(|e| panic!("cluster directory: owner failed: {e}"))
}

/// The cluster directory port: the owner of a cluster of either shape, of several clusters of one user and of several users, a
/// cluster that is not there, a change of hands, a deleted cluster, and a crowd asking at once.
pub async fn port_contract_cluster_directory(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    owners(port, fx).await;
    shapes(port, fx).await;
    changes(port, fx).await;
    removal(port, fx).await;
    crowd(port, fx).await;
}

async fn owners(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    let (first, second) = (fx.user().await, fx.user().await);
    let (a, b, c) = (
        fx.cluster(first).await,
        fx.cluster(second).await,
        fx.cluster(first).await,
    );
    assert_eq!(
        owner_of(port, a).await,
        Some(first),
        "cluster directory: the owner of a cluster is the user it was made for"
    );
    assert_eq!(
        owner_of(port, b).await,
        Some(second),
        "cluster directory: each cluster has its own owner"
    );
    assert_eq!(
        owner_of(port, c).await,
        Some(first),
        "cluster directory: a user may own several clusters, and each says so"
    );
    assert_eq!(
        owner_of(port, fx.id().await).await,
        None,
        "cluster directory: no cluster, no owner"
    );
    assert_eq!(
        owner_of(port, Uuid::nil()).await,
        None,
        "cluster directory: the nil id is no cluster"
    );
    // a user is not a cluster: the id of an owner is no cluster either
    assert_eq!(
        owner_of(port, first).await,
        None,
        "cluster directory: the lookup is by the id of the cluster, not of the owner"
    );
}

async fn shapes(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    let owner = fx.user().await;
    let (bare, full) = (fx.cluster(owner).await, fx.full_cluster(owner).await);
    assert_eq!(
        owner_of(port, bare).await,
        Some(owner),
        "cluster directory: a cluster whose optional columns are all empty has its owner"
    );
    assert_eq!(
        owner_of(port, full).await,
        Some(owner),
        "cluster directory: a cluster whose optional columns are all filled has its owner"
    );
}

async fn changes(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    let (owner, heir) = (fx.user().await, fx.user().await);
    let cluster = fx.cluster(owner).await;
    let bystander = fx.cluster(owner).await;
    assert_eq!(owner_of(port, cluster).await, Some(owner));

    fx.change_owner(cluster, heir).await;
    assert_eq!(
        owner_of(port, cluster).await,
        Some(heir),
        "cluster directory: a cluster that changed hands is read with its new owner at once"
    );
    assert_eq!(
        owner_of(port, bystander).await,
        Some(owner),
        "cluster directory: the other clusters of the old owner stay his"
    );
    fx.change_owner(cluster, owner).await;
    assert_eq!(
        owner_of(port, cluster).await,
        Some(owner),
        "cluster directory: and back again: nothing is remembered"
    );
}

async fn removal(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    let owner = fx.user().await;
    let (gone, kept) = (fx.cluster(owner).await, fx.full_cluster(owner).await);
    assert_eq!(owner_of(port, gone).await, Some(owner));
    fx.remove_cluster(gone).await;
    assert_eq!(
        owner_of(port, gone).await,
        None,
        "cluster directory: a deleted cluster has no owner (it is not an error)"
    );
    assert_eq!(
        owner_of(port, kept).await,
        Some(owner),
        "cluster directory: the deletion of one cluster touches no other"
    );
}

/// Thirty-two callers at once, each asking for one of four clusters of four users (or for none): every one is answered, and each
/// with the owner of ITS cluster (no answer is handed to the wrong caller).
async fn crowd(port: &dyn ClusterDirectory, fx: &dyn ClusterFixture) {
    let mut world = Vec::new();
    for _ in 0..4 {
        let owner = fx.user().await;
        world.push((fx.cluster(owner).await, Some(owner)));
    }
    world.push((fx.id().await, None));

    let asks: Vec<_> = (0..32).map(|i| world[i % world.len()]).collect();
    let answers = join_all(
        asks.iter()
            .map(|&(cluster, _)| async move { port.owner(cluster).await })
            .collect::<Vec<_>>(),
    )
    .await;
    for ((cluster, expected), answer) in asks.iter().zip(answers) {
        assert_eq!(
            answer.unwrap_or_else(|e| panic!("cluster directory: a call of the crowd failed: {e}")),
            *expected,
            "cluster directory: the answer to {cluster} in a crowd is its own owner"
        );
    }
}
