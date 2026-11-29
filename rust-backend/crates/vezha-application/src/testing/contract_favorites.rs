//! The contract suite of the process favourites port (VEZHA-35 PG1): `port_contract_process_favorites(port, fixture)`, the
//! checks every implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against
//! the Postgres adapter on a disposable database (the adapter's `tests/favorites_contract.rs`, database tier): a double and an
//! adapter that disagree on one line are a bug in one of them.
//!
//! The suite needs what a favourite points at (a user, a cluster: foreign keys), the means to read the audit rows the port wrote
//! (the port has no read for them: it writes them), and a way to let time pass between two creates so that `created_at`
//! orders them. Those are the [`FavoritesFixture`], one per implementation: the double plays it for itself, the adapter's
//! tests bring one over the real tables.

use async_trait::async_trait;
use uuid::Uuid;

use super::exec::join_all;
use crate::favorites::{
    AUDIT_CREATE_PROCESS_FAVORITE, AUDIT_DELETE_PROCESS_FAVORITE, AUDIT_NAME_CHARACTERS,
    AUDIT_RESOURCE_PROCESS_FAVORITE, CreateOutcome, NewProcessFavorite, ProcessFavorite,
    ProcessFavorites,
};
use crate::repo::RepoError;

/// One audit row as the contract reads it (the real table has more columns; these are the ones the port promises).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Who did it.
    pub actor_id: Uuid,
    /// The action text (`CreateProcessFavorite`, `DeleteProcessFavorite`).
    pub action: String,
    /// The resource type (`ProcessFavorite`).
    pub resource_type: String,
    /// The target.
    pub resource_id: Option<Uuid>,
    /// `metadata.name`: the bounded display name.
    pub name: Option<String>,
    /// The client address.
    pub client_ip: Option<String>,
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait FavoritesFixture: Send + Sync {
    /// A fresh id (the port has no random source).
    async fn id(&self) -> Uuid;

    /// A user that exists, new on every call.
    async fn user(&self) -> Uuid;

    /// A cluster that exists, owned by `owner`, new on every call.
    async fn cluster(&self, owner: Uuid) -> Uuid;

    /// Deletes the cluster the way the application does: what hangs off it goes with it (favourites, audit rows).
    async fn remove_cluster(&self, cluster: Uuid);

    /// The audit rows of `cluster`, oldest first.
    async fn audit(&self, cluster: Uuid) -> Vec<AuditEntry>;

    /// Lets time pass so that a row stored after this call has a later `created_at` than one stored before it.
    async fn settle(&self);
}

const IP: &str = "198.51.100.7";
const IP_OF_THE_DELETE: &str = "203.0.113.9";

fn new_favorite(
    id: Uuid,
    user: Uuid,
    cluster: Uuid,
    pattern: &str,
    name: &str,
) -> NewProcessFavorite {
    NewProcessFavorite {
        id,
        user_id: user,
        cluster_id: cluster,
        cmdline_pattern: pattern.to_string(),
        display_name: name.to_string(),
    }
}

async fn created(
    port: &dyn ProcessFavorites,
    fx: &dyn FavoritesFixture,
    user: Uuid,
    cluster: Uuid,
    pattern: &str,
    name: &str,
) -> ProcessFavorite {
    let new = new_favorite(fx.id().await, user, cluster, pattern, name);
    match port
        .create(new, Some(IP))
        .await
        .unwrap_or_else(|e| panic!("process favorites: create `{pattern}` failed: {e}"))
    {
        CreateOutcome::Created(row) => row,
        CreateOutcome::Duplicate => {
            panic!("process favorites: `{pattern}` was refused as a duplicate")
        }
    }
}

async fn listed(port: &dyn ProcessFavorites, cluster: Uuid) -> Vec<ProcessFavorite> {
    port.list(cluster)
        .await
        .unwrap_or_else(|e| panic!("process favorites: list failed: {e}"))
}

async fn duplicate(
    port: &dyn ProcessFavorites,
    fx: &dyn FavoritesFixture,
    user: Uuid,
    cluster: Uuid,
    pattern: &str,
    name: &str,
) -> bool {
    let new = new_favorite(fx.id().await, user, cluster, pattern, name);
    match port
        .create(new, Some(IP))
        .await
        .unwrap_or_else(|e| panic!("process favorites: create `{pattern}` failed: {e}"))
    {
        CreateOutcome::Created(_) => false,
        CreateOutcome::Duplicate => true,
    }
}

/// The favourites port: lookups, the order of the list, the unit of the duplicate rule, the audit rows (what they hold and when
/// they are NOT written), the delete, the foreign keys, the cascade and the concurrent pair.
pub async fn port_contract_process_favorites(
    port: &dyn ProcessFavorites,
    fx: &dyn FavoritesFixture,
) {
    lookups(port, fx).await;
    order_and_isolation(port, fx).await;
    duplicates(port, fx).await;
    audit_rows(port, fx).await;
    deletes(port, fx).await;
    references(port, fx).await;
    cascade(port, fx).await;
    concurrent_pair(port, fx).await;
}

async fn lookups(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let (cluster, other_cluster) = (fx.cluster(owner).await, fx.cluster(other).await);

    assert_eq!(
        port.cluster_owner(cluster)
            .await
            .expect("process favorites: cluster_owner"),
        Some(owner),
        "process favorites: the owner of a cluster is the user it was made for"
    );
    assert_eq!(
        port.cluster_owner(other_cluster)
            .await
            .expect("process favorites: cluster_owner"),
        Some(other),
        "process favorites: each cluster has its own owner"
    );
    assert_eq!(
        port.cluster_owner(fx.id().await)
            .await
            .expect("process favorites: cluster_owner"),
        None,
        "process favorites: no cluster, no owner"
    );
    assert!(
        listed(port, cluster).await.is_empty(),
        "process favorites: a cluster without favourites lists none"
    );
    assert!(
        listed(port, fx.id().await).await.is_empty(),
        "process favorites: an unknown cluster lists none (it is not an error)"
    );
    assert_eq!(
        port.ownership(fx.id().await)
            .await
            .expect("process favorites: ownership"),
        None,
        "process favorites: an unknown favourite has no maker"
    );
}

async fn order_and_isolation(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let (cluster, other_cluster) = (fx.cluster(owner).await, fx.cluster(other).await);

    // three favourites, each a moment after the other, made by two users
    let mut made = Vec::new();
    for (pattern, user) in [
        ("nginx: master", owner),
        ("postgres", other),
        ("redis-server *:6379", owner),
    ] {
        let row = created(
            port,
            fx,
            user,
            cluster,
            pattern,
            &format!("name of {pattern}"),
        )
        .await;
        assert_eq!(
            row.user_id, user,
            "process favorites: the row is the maker's"
        );
        assert_eq!(
            row.cluster_id, cluster,
            "process favorites: the row is in its cluster"
        );
        assert_eq!(
            row.cmdline_pattern, pattern,
            "process favorites: the pattern is stored as given"
        );
        assert_eq!(
            row.display_name,
            format!("name of {pattern}"),
            "process favorites: the name is stored as given"
        );
        made.push(row);
        fx.settle().await;
    }
    assert!(
        made[0].created_at < made[1].created_at && made[1].created_at < made[2].created_at,
        "process favorites: the fixture lets time pass between two creates, so created_at grows"
    );

    // a favourite in another cluster (the same pattern as one of the first: a new favourite there)
    let foreign = created(port, fx, other, other_cluster, "nginx: master", "foreign").await;

    assert_eq!(
        listed(port, cluster).await,
        made,
        "process favorites: the list is the favourites of the cluster, oldest first, every field as stored"
    );
    assert_eq!(
        listed(port, other_cluster).await,
        vec![foreign.clone()],
        "process favorites: another cluster lists only its own"
    );
    for row in &made {
        let found = port
            .ownership(row.id)
            .await
            .expect("process favorites: ownership");
        assert_eq!(
            found.map(|o| (o.user_id, o.cluster_id)),
            Some((row.user_id, row.cluster_id)),
            "process favorites: the maker and the cluster of a favourite"
        );
    }

    // ONE favourite per row of the audit trail: the three creates, in order, nothing else
    let trail = fx.audit(cluster).await;
    assert_eq!(
        trail.iter().map(|a| a.resource_id).collect::<Vec<_>>(),
        made.iter().map(|r| Some(r.id)).collect::<Vec<_>>(),
        "process favorites: one audit row per create, in the order of the creates"
    );
    assert_eq!(
        fx.audit(other_cluster).await.len(),
        1,
        "process favorites: the audit row belongs to the cluster of the favourite"
    );
}

async fn duplicates(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let cluster = fx.cluster(owner).await;
    let other_cluster = fx.cluster(other).await;

    let first = created(port, fx, owner, cluster, "pg1-dup", "first").await;
    let audit_before = fx.audit(cluster).await.len();

    // the same pair is refused whoever asks and whatever the name
    assert!(
        duplicate(port, fx, owner, cluster, "pg1-dup", "first").await,
        "process favorites: the same pattern again is a duplicate"
    );
    assert!(
        duplicate(port, fx, other, cluster, "pg1-dup", "another name").await,
        "process favorites: a duplicate is a duplicate for every user"
    );
    assert_eq!(
        listed(port, cluster).await,
        vec![first.clone()],
        "process favorites: a duplicate changes no row"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        audit_before,
        "process favorites: a duplicate writes no audit row"
    );

    // what differs in the key is another favourite: the case, a blank at either end, the cluster
    for pattern in ["PG1-DUP", "pg1-dup ", " pg1-dup", "pg1-dup\t"] {
        assert!(
            !duplicate(port, fx, owner, cluster, pattern, "variant").await,
            "process favorites: `{pattern:?}` differs from `pg1-dup` byte for byte, so it is a new favourite"
        );
    }
    assert!(
        !duplicate(port, fx, other, other_cluster, "pg1-dup", "other cluster").await,
        "process favorites: the same pattern in another cluster is a new favourite"
    );
    assert_eq!(
        listed(port, cluster).await.len(),
        5,
        "process favorites: the original and four variants"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        audit_before + 4,
        "process favorites: one audit row per favourite that was made"
    );

    // a pattern has no length limit (a Java class path), and two long ones that differ at the end differ
    let long = "x".repeat(10_000);
    let mut longer = long.clone();
    longer.push('y');
    let mut other_end = long.clone();
    other_end.pop();
    other_end.push('z');
    assert!(
        !duplicate(port, fx, owner, cluster, &long, "long").await,
        "process favorites: a 10 kB pattern is stored"
    );
    assert!(
        duplicate(port, fx, owner, cluster, &long, "long").await,
        "process favorites: a 10 kB pattern is a duplicate of itself"
    );
    assert!(
        !duplicate(port, fx, owner, cluster, &longer, "longer").await,
        "process favorites: a longer pattern is another"
    );
    assert!(
        !duplicate(port, fx, owner, cluster, &other_end, "other end").await,
        "process favorites: a pattern that differs at the end is another"
    );
    let stored = listed(port, cluster).await;
    assert_eq!(
        stored.iter().filter(|f| f.cmdline_pattern == long).count(),
        1,
        "process favorites: the long pattern was stored once"
    );
    assert!(
        stored
            .iter()
            .any(|f| f.cmdline_pattern == long && f.display_name == "long"),
        "process favorites: the long pattern is stored whole"
    );
}

async fn audit_rows(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let cluster = fx.cluster(owner).await;

    // the detail is the first 64 CHARACTERS of the name: bytes would cut a two- or four-byte character in half
    let names = [
        ("pg1-short", "name".to_string(), "name".to_string()),
        (
            "pg1-64",
            "n".repeat(AUDIT_NAME_CHARACTERS),
            "n".repeat(AUDIT_NAME_CHARACTERS),
        ),
        (
            "pg1-65",
            "n".repeat(AUDIT_NAME_CHARACTERS + 1),
            "n".repeat(AUDIT_NAME_CHARACTERS),
        ),
        (
            "pg1-two-byte",
            "\u{e9}".repeat(70),
            "\u{e9}".repeat(AUDIT_NAME_CHARACTERS),
        ),
        (
            "pg1-four-byte",
            "\u{1F600}".repeat(70),
            "\u{1F600}".repeat(AUDIT_NAME_CHARACTERS),
        ),
    ];
    for (pattern, name, bounded) in &names {
        let row = created(port, fx, owner, cluster, pattern, name).await;
        assert_eq!(
            &row.display_name, name,
            "process favorites: `{pattern}`: the stored name is whole"
        );
        let trail = fx.audit(cluster).await;
        let entry = trail
            .iter()
            .rev()
            .find(|a| a.resource_id == Some(row.id))
            .unwrap_or_else(|| {
                panic!("process favorites: `{pattern}`: no audit row of the create")
            });
        assert_eq!(
            entry,
            &AuditEntry {
                actor_id: owner,
                action: AUDIT_CREATE_PROCESS_FAVORITE.to_string(),
                resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE.to_string(),
                resource_id: Some(row.id),
                name: Some(bounded.clone()),
                client_ip: Some(IP.to_string()),
            },
            "process favorites: `{pattern}`: the audit row of the create"
        );
    }
    assert_eq!(
        fx.audit(cluster).await.len(),
        names.len(),
        "process favorites: one audit row per create"
    );

    // a request that has no client address writes its audit rows with none (the column is NULL), create and delete alike
    let new = new_favorite(
        fx.id().await,
        owner,
        cluster,
        "pg1-no-address",
        "no address",
    );
    let row = match port
        .create(new, None)
        .await
        .expect("process favorites: create without an address")
    {
        CreateOutcome::Created(row) => row,
        CreateOutcome::Duplicate => {
            panic!("process favorites: a new pattern was refused as a duplicate")
        }
    };
    fx.settle().await;
    assert!(
        port.delete(row.id, owner, None)
            .await
            .expect("process favorites: delete without an address"),
        "process favorites: the favourite made without an address is deleted"
    );
    let trail = fx.audit(cluster).await;
    let of_it: Vec<&AuditEntry> = trail
        .iter()
        .filter(|a| a.resource_id == Some(row.id))
        .collect();
    assert_eq!(
        of_it.len(),
        2,
        "process favorites: one audit row for the create and one for the delete"
    );
    assert!(
        of_it.iter().all(|a| a.client_ip.is_none()),
        "process favorites: no client address, no address in the audit row"
    );

    // the delete writes the same shape with the DELETING actor and the delete's own address
    let row = created(
        port,
        fx,
        owner,
        cluster,
        "pg1-to-delete",
        &"\u{e9}".repeat(70),
    )
    .await;
    fx.settle().await;
    let before = fx.audit(cluster).await.len();
    assert!(
        port.delete(row.id, other, Some(IP_OF_THE_DELETE))
            .await
            .expect("process favorites: delete"),
        "process favorites: the delete of a favourite that exists says so"
    );
    let trail = fx.audit(cluster).await;
    assert_eq!(
        trail.len(),
        before + 1,
        "process favorites: the delete writes one audit row"
    );
    assert_eq!(
        trail.last().expect("a row"),
        &AuditEntry {
            actor_id: other,
            action: AUDIT_DELETE_PROCESS_FAVORITE.to_string(),
            resource_type: AUDIT_RESOURCE_PROCESS_FAVORITE.to_string(),
            resource_id: Some(row.id),
            name: Some("\u{e9}".repeat(AUDIT_NAME_CHARACTERS)),
            client_ip: Some(IP_OF_THE_DELETE.to_string()),
        },
        "process favorites: the audit row of the delete is the deleting actor's, in the cluster of the favourite"
    );
}

async fn deletes(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let (cluster, other_cluster) = (fx.cluster(owner).await, fx.cluster(other).await);
    let keep = created(port, fx, owner, cluster, "keep", "keep").await;
    let gone = created(port, fx, owner, cluster, "same", "gone").await;
    let same_elsewhere = created(port, fx, other, other_cluster, "same", "elsewhere").await;
    let audit_before = fx.audit(cluster).await.len();

    assert!(
        port.delete(gone.id, owner, Some(IP))
            .await
            .expect("process favorites: delete"),
        "process favorites: a favourite that exists is deleted"
    );
    assert_eq!(
        listed(port, cluster).await,
        vec![keep.clone()],
        "process favorites: the deleted favourite leaves the list and only it"
    );
    assert_eq!(
        listed(port, other_cluster).await,
        vec![same_elsewhere.clone()],
        "process favorites: the same pattern in another cluster is untouched"
    );
    assert_eq!(
        port.ownership(gone.id)
            .await
            .expect("process favorites: ownership"),
        None,
        "process favorites: a deleted favourite has no maker any more"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        audit_before + 1,
        "process favorites: one audit row for the delete"
    );

    // a delete that finds nothing (the second of a pair, an unknown id) is `false` and writes nothing
    assert!(
        !port
            .delete(gone.id, owner, Some(IP))
            .await
            .expect("process favorites: delete"),
        "process favorites: deleting twice is false the second time"
    );
    assert!(
        !port
            .delete(fx.id().await, owner, Some(IP))
            .await
            .expect("process favorites: delete"),
        "process favorites: deleting an unknown favourite is false"
    );
    assert_eq!(
        fx.audit(cluster).await.len(),
        audit_before + 1,
        "process favorites: a delete that found nothing writes no audit row"
    );

    // the pattern is free again after the delete
    assert!(
        !duplicate(port, fx, owner, cluster, "same", "again").await,
        "process favorites: a deleted favourite's pattern can be made again"
    );
}

async fn references(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;

    let no_cluster = new_favorite(fx.id().await, owner, fx.id().await, "pg1-ref", "ref");
    let refused = port.create(no_cluster, Some(IP)).await;
    assert!(
        matches!(refused, Err(RepoError::Reference { .. })),
        "process favorites: a cluster that does not exist is a Reference error, got {refused:?}"
    );
    let no_user = new_favorite(fx.id().await, fx.id().await, cluster, "pg1-ref", "ref");
    let refused = port.create(no_user, Some(IP)).await;
    assert!(
        matches!(refused, Err(RepoError::Reference { .. })),
        "process favorites: a user that does not exist is a Reference error, got {refused:?}"
    );
    assert!(
        listed(port, cluster).await.is_empty(),
        "process favorites: a refused create stores nothing"
    );
    assert!(
        fx.audit(cluster).await.is_empty(),
        "process favorites: a refused create writes no audit row"
    );
}

async fn cascade(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    let owner = fx.user().await;
    let (cluster, survivor) = (fx.cluster(owner).await, fx.cluster(owner).await);
    let a = created(port, fx, owner, cluster, "a", "a").await;
    let b = created(port, fx, owner, cluster, "b", "b").await;
    let kept = created(port, fx, owner, survivor, "a", "kept").await;

    fx.remove_cluster(cluster).await;
    assert!(
        listed(port, cluster).await.is_empty(),
        "process favorites: a deleted cluster takes its favourites with it"
    );
    assert_eq!(
        port.cluster_owner(cluster)
            .await
            .expect("process favorites: cluster_owner"),
        None
    );
    for gone in [a.id, b.id] {
        assert_eq!(
            port.ownership(gone)
                .await
                .expect("process favorites: ownership"),
            None
        );
    }
    assert_eq!(
        listed(port, survivor).await,
        vec![kept],
        "process favorites: another cluster keeps its favourites"
    );
}

/// Several callers at once make the same favourite: exactly one is created, the others are duplicates, one audit row; several
/// delete it at once: exactly one deletes, one audit row of the delete.
async fn concurrent_pair(port: &dyn ProcessFavorites, fx: &dyn FavoritesFixture) {
    const CALLERS: usize = 8;
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let mut users = Vec::new();
    for _ in 0..CALLERS {
        users.push(fx.user().await);
    }
    let mut ids = Vec::new();
    for _ in 0..CALLERS {
        ids.push(fx.id().await);
    }

    let outcomes = join_all(
        users
            .iter()
            .zip(&ids)
            .map(|(user, id)| {
                port.create(
                    new_favorite(*id, *user, cluster, "race", &format!("by {user}")),
                    Some(IP),
                )
            })
            .collect(),
    )
    .await;
    let mut winners = Vec::new();
    for outcome in outcomes {
        match outcome.expect(
            "process favorites: a concurrent create is a Created or a Duplicate, never an error",
        ) {
            CreateOutcome::Created(row) => winners.push(row),
            CreateOutcome::Duplicate => {}
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "process favorites: of {CALLERS} concurrent creates of one pair exactly one wins"
    );
    assert_eq!(
        listed(port, cluster).await,
        winners,
        "process favorites: one row"
    );
    let trail = fx.audit(cluster).await;
    assert_eq!(
        trail.len(),
        1,
        "process favorites: one audit row: the losers write none"
    );
    assert_eq!(trail[0].resource_id, Some(winners[0].id));
    assert_eq!(
        trail[0].actor_id, winners[0].user_id,
        "process favorites: the audit actor is the winner"
    );

    let favorite = winners[0].id;
    let deleted = join_all(
        (0..CALLERS)
            .map(|_| port.delete(favorite, owner, Some(IP_OF_THE_DELETE)))
            .collect(),
    )
    .await;
    let deleted: Vec<bool> = deleted
        .into_iter()
        .map(|r| {
            r.expect("process favorites: a concurrent delete is true or false, never an error")
        })
        .collect();
    assert_eq!(
        deleted.iter().filter(|d| **d).count(),
        1,
        "process favorites: of {CALLERS} concurrent deletes exactly one deletes"
    );
    assert!(listed(port, cluster).await.is_empty());
    let trail = fx.audit(cluster).await;
    assert_eq!(
        trail
            .iter()
            .filter(|a| a.action == AUDIT_DELETE_PROCESS_FAVORITE)
            .count(),
        1,
        "process favorites: one audit row of the delete: the others found nothing"
    );
}
