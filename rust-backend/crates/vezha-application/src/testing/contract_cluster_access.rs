//! The contract suite of the cluster access port (VEZHA-35 PG2b): `port_contract_cluster_access(port, fixture)`, the checks every
//! implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the Postgres adapter on a
//! disposable database (the adapter's `tests/access_contract.rs`, database tier): a double and an adapter that disagree on one line are a
//! bug in one of them.
//!
//! The suite needs what the facts point at: users (a foreign key), clusters (the [`ClusterFixture`]), member rows, the marks of an
//! account and the legacy grants table, which a deployment may or may not have. Those are the [`AccessFixture`] on top of the cluster
//! fixture, one per implementation: the double plays it for itself, the adapter's tests bring one over the real tables.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::access::OwnerState;

use super::contract_clusters::ClusterFixture;
use super::exec::join_all;
use crate::cluster_access::{ClusterAccess, ClusterOwner};

/// What the access contract needs on top of [`ClusterFixture`].
#[async_trait]
pub trait AccessFixture: ClusterFixture {
    /// Sets the member row of `user` in `cluster` to `role` (the role is free text and is stored as given); a second call for the same
    /// pair replaces the role.
    async fn set_member(&self, cluster: Uuid, user: Uuid, role: &str);

    /// Removes the member row of `user` in `cluster`.
    async fn remove_member(&self, cluster: Uuid, user: Uuid);

    /// Gives the account of `user` exactly the marks of `state` (`Active`: none; `Deleted`: deleted; `Blocked`: blocked;
    /// `PlatformPaused`: paused) and no other. `Missing` cannot be set (a user is created with its account).
    async fn set_standing(&self, user: Uuid, state: OwnerState);

    /// Creates (`true`) or drops (`false`) the legacy grants table. A fresh environment has none (the baseline schema does not create
    /// it); a table that is dropped and created again is empty.
    async fn grants_table(&self, present: bool);

    /// Adds a row to the legacy grants table, which must be there.
    async fn grant(&self, cluster: Uuid, user: Uuid);

    /// Adds a server to `cluster` and returns its id.
    async fn server(&self, cluster: Uuid) -> Uuid;

    /// Moves `server` to `cluster` (both exist).
    async fn move_server(&self, server: Uuid, cluster: Uuid);

    /// Deletes `server`.
    async fn remove_server(&self, server: Uuid);
}

async fn server_of(port: &dyn ClusterAccess, server: Uuid) -> Option<Uuid> {
    port.server_cluster(server)
        .await
        .unwrap_or_else(|e| panic!("cluster access: server_cluster failed: {e}"))
}

async fn owner_of(port: &dyn ClusterAccess, cluster: Uuid) -> Option<ClusterOwner> {
    port.owner(cluster)
        .await
        .unwrap_or_else(|e| panic!("cluster access: owner failed: {e}"))
}

async fn role_of(port: &dyn ClusterAccess, cluster: Uuid, user: Uuid) -> Option<String> {
    port.member_role(cluster, user)
        .await
        .unwrap_or_else(|e| panic!("cluster access: member_role failed: {e}"))
}

async fn grant_of(port: &dyn ClusterAccess, cluster: Uuid, user: Uuid) -> bool {
    port.holds_grant(cluster, user)
        .await
        .unwrap_or_else(|e| panic!("cluster access: holds_grant failed: {e}"))
}

async fn standing_of(port: &dyn ClusterAccess, cluster: Uuid) -> OwnerState {
    owner_of(port, cluster)
        .await
        .unwrap_or_else(|| panic!("cluster access: the cluster {cluster} has no owner"))
        .state
}

/// The cluster access port: the owner and its standing, the member rows, the legacy grants (absent and present), and a crowd.
pub async fn port_contract_cluster_access(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    owners(port, fx).await;
    standings(port, fx).await;
    members(port, fx).await;
    removal(port, fx).await;
    grants(port, fx).await;
    servers(port, fx).await;
    crowd(port, fx).await;
}

/// The cluster of a server (PG2c-1): the row as it is now, per server, a move seen at once, a deleted server and a server of a deleted
/// cluster gone, an id that is no server (the id of a cluster, of a user, the nil id) nothing.
async fn servers(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let (first, second) = (fx.cluster(owner).await, fx.cluster(owner).await);
    let (a, b, c) = (
        fx.server(first).await,
        fx.server(first).await,
        fx.server(second).await,
    );
    for (server, cluster) in [(a, first), (b, first), (c, second)] {
        assert_eq!(
            server_of(port, server).await,
            Some(cluster),
            "cluster access: a server belongs to the cluster its row names, each to its own"
        );
    }
    assert_eq!(
        server_of(port, fx.id().await).await,
        None,
        "cluster access: no server, no cluster"
    );
    for not_a_server in [Uuid::nil(), first, owner] {
        assert_eq!(
            server_of(port, not_a_server).await,
            None,
            "cluster access: the lookup is by the id of the server: the id of a cluster or of a user is no server"
        );
    }
    // a move is seen at once, and back again
    fx.move_server(a, second).await;
    assert_eq!(
        server_of(port, a).await,
        Some(second),
        "cluster access: a server that moved is read in its new cluster at once"
    );
    assert_eq!(
        server_of(port, b).await,
        Some(first),
        "cluster access: a move touches that server only"
    );
    fx.move_server(a, first).await;
    assert_eq!(
        server_of(port, a).await,
        Some(first),
        "cluster access: and back again: nothing is remembered"
    );
    // a deleted server is gone, and so are the servers of a deleted cluster
    fx.remove_server(b).await;
    assert_eq!(
        server_of(port, b).await,
        None,
        "cluster access: a deleted server has no cluster"
    );
    assert_eq!(server_of(port, a).await, Some(first));
    fx.remove_server(a).await;
    fx.remove_cluster(first).await;
    // (PG2c-1 QA: a deleted cluster takes ITS servers only. A double that dropped the servers of every OTHER cluster with it
    // survived the suite, because the next line deleted the other cluster too.)
    assert_eq!(
        server_of(port, c).await,
        Some(second),
        "cluster access: a deleted cluster takes its own servers only"
    );
    fx.remove_cluster(second).await;
    assert_eq!(
        server_of(port, c).await,
        None,
        "cluster access: the servers go with their cluster"
    );
    // thirty-two callers at once, each asks for ITS server: no answer is handed to the wrong caller
    let mut world = Vec::new();
    for _ in 0..4 {
        let cluster = fx.cluster(owner).await;
        world.push((fx.server(cluster).await, cluster));
    }
    let asks: Vec<_> = (0..32).map(|i| world[i % world.len()]).collect();
    let answers = join_all(
        asks.iter()
            .map(|&(server, _)| async move { port.server_cluster(server).await })
            .collect::<Vec<_>>(),
    )
    .await;
    for (i, ((server, cluster), answer)) in asks.iter().zip(answers).enumerate() {
        assert_eq!(
            answer.unwrap(),
            Some(*cluster),
            "cluster access: the answer to call {i} on the server {server} in a crowd: its cluster"
        );
    }
}

async fn owners(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let (first, second) = (fx.user().await, fx.user().await);
    let (bare, full) = (fx.cluster(first).await, fx.full_cluster(second).await);
    for (cluster, owner, shape) in [(bare, first, "bare"), (full, second, "full")] {
        let found = owner_of(port, cluster).await.unwrap_or_else(|| {
            panic!("cluster access: a {shape} cluster has an owner, it has none")
        });
        assert_eq!(
            found.id, owner,
            "cluster access: the owner of a {shape} cluster is the user it was made for"
        );
        assert_eq!(
            found.state,
            OwnerState::Active,
            "cluster access: a user nobody has marked is active"
        );
    }
    assert_eq!(
        owner_of(port, fx.id().await).await,
        None,
        "cluster access: no cluster, no owner"
    );
    assert_eq!(
        owner_of(port, Uuid::nil()).await,
        None,
        "cluster access: the nil id is no cluster"
    );
    assert_eq!(
        owner_of(port, first).await,
        None,
        "cluster access: the lookup is by the id of the cluster, not of the owner"
    );
    // a change of hands is seen at once, and back again
    fx.change_owner(bare, second).await;
    assert_eq!(
        owner_of(port, bare).await.map(|o| o.id),
        Some(second),
        "cluster access: a cluster that changed hands is read with its new owner at once"
    );
    fx.change_owner(bare, first).await;
    assert_eq!(
        owner_of(port, bare).await.map(|o| o.id),
        Some(first),
        "cluster access: and back again: nothing is remembered"
    );
}

/// The standing is the one of the OWNER'S account, read now: each mark, the marks replaced, and the owner of another cluster untouched.
async fn standings(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let (cluster, bystander) = (fx.cluster(owner).await, fx.cluster(other).await);
    for state in [
        OwnerState::Deleted,
        OwnerState::Blocked,
        OwnerState::PlatformPaused,
        OwnerState::Active,
    ] {
        fx.set_standing(owner, state).await;
        assert_eq!(
            standing_of(port, cluster).await,
            state,
            "cluster access: the owner's account is {state:?} and the next call says so"
        );
        assert_eq!(
            standing_of(port, bystander).await,
            OwnerState::Active,
            "cluster access: the account of another cluster's owner is not touched"
        );
    }
    // the member of a cluster is not its owner: his marks are not the cluster's
    let member = fx.user().await;
    fx.set_member(cluster, member, "Admin").await;
    fx.set_standing(member, OwnerState::Deleted).await;
    assert_eq!(
        standing_of(port, cluster).await,
        OwnerState::Active,
        "cluster access: the standing is the OWNER's, a deleted member does not hide the cluster"
    );
}

async fn members(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let (admin, manager, viewer, stranger) = (
        fx.user().await,
        fx.user().await,
        fx.user().await,
        fx.user().await,
    );
    let (cluster, other) = (fx.cluster(owner).await, fx.cluster(owner).await);
    fx.set_member(cluster, admin, "Admin").await;
    fx.set_member(cluster, manager, "Manager").await;
    fx.set_member(cluster, viewer, "Viewer").await;
    fx.set_member(other, viewer, "Admin").await;
    for (user, role) in [(admin, "Admin"), (manager, "Manager"), (viewer, "Viewer")] {
        assert_eq!(
            role_of(port, cluster, user).await.as_deref(),
            Some(role),
            "cluster access: a member has the role of his row"
        );
    }
    assert_eq!(
        role_of(port, other, viewer).await.as_deref(),
        Some("Admin"),
        "cluster access: a role belongs to ONE cluster: the same user is an Admin of another"
    );
    assert_eq!(
        role_of(port, cluster, stranger).await,
        None,
        "cluster access: a user with no member row has no role"
    );
    assert_eq!(
        role_of(port, cluster, owner).await,
        None,
        "cluster access: the owner has no member row: his standing comes from `owner`"
    );
    assert_eq!(
        role_of(port, fx.id().await, admin).await,
        None,
        "cluster access: no cluster, no role"
    );
    assert_eq!(
        role_of(port, other, manager).await,
        None,
        "cluster access: the manager of one cluster is nothing in the other"
    );
    // the role is text as stored: an unknown role comes back as written (the caller ranks it last), and a change is seen at once
    fx.set_member(cluster, stranger, "Auditor").await;
    assert_eq!(
        role_of(port, cluster, stranger).await.as_deref(),
        Some("Auditor"),
        "cluster access: a role the application does not know is returned as stored"
    );
    fx.set_member(cluster, viewer, "Manager").await;
    assert_eq!(
        role_of(port, cluster, viewer).await.as_deref(),
        Some("Manager"),
        "cluster access: a role that changed is read as it is now"
    );
    // the role text is compared as stored, not folded
    fx.set_member(cluster, manager, "admin").await;
    assert_eq!(
        role_of(port, cluster, manager).await.as_deref(),
        Some("admin"),
        "cluster access: the role is returned with the case it was stored in"
    );
    // PG2b QA: padding, a line break and the empty text are part of the text: nothing is trimmed on the way out (a double that trims
    // passed this suite before; the ladder ranks only the four exact texts, so a trimmed ` Admin` would be a privilege)
    for odd in [" Admin", "Admin ", "Admin\n", "ADMIN", ""] {
        fx.set_member(cluster, manager, odd).await;
        assert_eq!(
            role_of(port, cluster, manager).await.as_deref(),
            Some(odd),
            "cluster access: the role text {odd:?} is returned exactly as stored"
        );
    }
}

async fn removal(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let (member, kept_member) = (fx.user().await, fx.user().await);
    let (gone, kept) = (fx.cluster(owner).await, fx.cluster(owner).await);
    fx.set_member(gone, member, "Admin").await;
    fx.set_member(kept, kept_member, "Viewer").await;
    fx.remove_member(gone, member).await;
    assert_eq!(
        role_of(port, gone, member).await,
        None,
        "cluster access: a removed member row is no role"
    );
    fx.set_member(gone, member, "Admin").await;
    fx.remove_cluster(gone).await;
    assert_eq!(owner_of(port, gone).await, None);
    assert_eq!(
        role_of(port, gone, member).await,
        None,
        "cluster access: the member rows go with their cluster"
    );
    assert_eq!(
        role_of(port, kept, kept_member).await.as_deref(),
        Some("Viewer"),
        "cluster access: the deletion of one cluster touches no other"
    );
}

/// The legacy grants table is optional: absent, nobody holds a grant and that is no error; present, the answer is the row; dropped
/// again, the rows are gone with it.
async fn grants(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let (holder, other) = (fx.user().await, fx.user().await);
    let (cluster, elsewhere) = (fx.cluster(owner).await, fx.cluster(owner).await);

    fx.grants_table(false).await;
    for user in [holder, other, owner] {
        assert!(
            !grant_of(port, cluster, user).await,
            "cluster access: without the legacy table nobody holds a grant, and it is not an error"
        );
    }
    assert!(!grant_of(port, fx.id().await, holder).await);

    fx.grants_table(true).await;
    assert!(
        !grant_of(port, cluster, holder).await,
        "cluster access: the table is there and empty: nobody holds a grant"
    );
    fx.grant(cluster, holder).await;
    assert!(
        grant_of(port, cluster, holder).await,
        "cluster access: a grant holder holds the grant"
    );
    assert!(
        !grant_of(port, cluster, other).await,
        "cluster access: a grant is the holder's"
    );
    assert!(
        !grant_of(port, elsewhere, holder).await,
        "cluster access: a grant is for ONE cluster"
    );
    assert!(
        !grant_of(port, fx.id().await, holder).await,
        "cluster access: a grant on a cluster that is not there is nothing"
    );
    // a grant is not a member row and not the ownership
    assert_eq!(role_of(port, cluster, holder).await, None);
    assert_eq!(owner_of(port, cluster).await.map(|o| o.id), Some(owner));

    fx.grants_table(false).await;
    assert!(
        !grant_of(port, cluster, holder).await,
        "cluster access: the grants went with the table"
    );
}

/// Thirty-two callers at once, each asking one of the three questions about its own cluster and user: every one is answered, and each
/// with the fact of ITS pair (no answer is handed to the wrong caller).
async fn crowd(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    fx.grants_table(true).await;
    let mut world = Vec::new();
    for i in 0..4 {
        let (owner, member) = (fx.user().await, fx.user().await);
        let cluster = fx.cluster(owner).await;
        fx.set_member(
            cluster,
            member,
            ["Admin", "Manager", "Viewer", "Auditor"][i],
        )
        .await;
        if i % 2 == 0 {
            fx.grant(cluster, owner).await;
        }
        world.push((
            cluster,
            owner,
            member,
            ["Admin", "Manager", "Viewer", "Auditor"][i],
            i % 2 == 0,
        ));
    }
    let asks: Vec<_> = (0..32).map(|i| world[i % world.len()]).collect();
    let answers = join_all(
        asks.iter()
            .enumerate()
            .map(|(i, &(cluster, owner, member, _, _))| async move {
                match i % 3 {
                    0 => (
                        port.owner(cluster).await.map(|o| o.map(|o| o.id)),
                        Ok(None),
                        Ok(false),
                    ),
                    1 => (Ok(None), port.member_role(cluster, member).await, Ok(false)),
                    _ => (Ok(None), Ok(None), port.holds_grant(cluster, owner).await),
                }
            })
            .collect::<Vec<_>>(),
    )
    .await;
    for (i, ((cluster, owner, _, role, granted), (own, found, held))) in
        asks.iter().zip(answers).enumerate()
    {
        let context = format!("cluster access: the answer to call {i} on {cluster} in a crowd");
        match i % 3 {
            0 => assert_eq!(own.unwrap(), Some(*owner), "{context}: its owner"),
            1 => assert_eq!(
                found.unwrap().as_deref(),
                Some(*role),
                "{context}: its role"
            ),
            _ => assert_eq!(held.unwrap(), *granted, "{context}: its grant"),
        }
    }
    fx.grants_table(false).await;
}
