//! The contract of the server registry port (VEZHA-29 S-RAW-7): the rules of [`crate::ServerRegistry`] as sections that run against the
//! in-memory double (plain tier) and against the real adapter (database tier). Each section builds the world it needs through the
//! [`RegistryFixture`] (what the port cannot make: clusters, servers, incidents, codes, the legacy row, a failing step of the delete), so a
//! plant (a wrapper with one flaw) names the section it turns red.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::entities::Server;

use crate::server_registry::{AliasChange, ServerRegistry, ServerUpdate};

/// A step of the delete that a fixture can make fail (a trigger on the real tables, a flag on the double).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteStep {
    /// The delete of the events of the server's incidents.
    Events,
    /// The delete of the incidents.
    Incidents,
    /// The delete of the reconnect code of the unified `otps` table.
    Code,
    /// The delete of the server's row.
    Server,
}

/// What the tables hold of one server's dependents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The server's row is there.
    pub server: bool,
    /// Incidents of the server.
    pub incidents: usize,
    /// Events of those incidents.
    pub events: usize,
    /// The `server_reconnect` codes of the unified table.
    pub codes: usize,
    /// Rows of the legacy `enrollment_otps` table naming the server (0 when the table is not there).
    pub legacy: usize,
}

/// What the contract needs of a world the port cannot make.
#[async_trait]
pub trait RegistryFixture: Send + Sync {
    /// A cluster with an owner.
    async fn cluster(&self) -> Uuid;
    /// A server named `name` of `cluster`; created after every server made before it.
    async fn server(&self, cluster: Uuid, name: &str) -> Uuid;
    /// An incident of `server` with `events` events.
    async fn incident(&self, server: Uuid, events: usize);
    /// The `server_reconnect` code of `server` in the unified table.
    async fn reconnect_code(&self, server: Uuid);
    /// A row of the legacy `enrollment_otps` table that names `server` and blocks its row (the table is made when it is not there).
    async fn legacy_row(&self, server: Uuid);
    /// What the tables hold of `server` and its dependents.
    async fn held(&self, server: Uuid) -> Held;
    /// Makes `step` of the next deletes fail (until [`RegistryFixture::repair`]).
    async fn break_step(&self, step: DeleteStep);
    /// Undoes [`RegistryFixture::break_step`].
    async fn repair(&self);
}

fn same(a: &Server, b: &Server) -> bool {
    a.id == b.id
        && a.cluster_id == b.cluster_id
        && a.name == b.name
        && a.alias == b.alias
        && a.ingest_mode == b.ingest_mode
        && a.platform_paused == b.platform_paused
        && a.hostname == b.hostname
        && a.ip_stick_mode == b.ip_stick_mode
}

/// Every section on a world of its own.
pub async fn port_contract_server_registry(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    contract_reads(registry, world).await;
    contract_update_changes_only_what_is_given(registry, world).await;
    contract_alias_is_kept_set_and_cleared(registry, world).await;
    contract_update_of_nothing_and_of_an_unknown_server(registry, world).await;
    contract_pause(registry, world).await;
    contract_delete_takes_the_dependents_and_only_them(registry, world).await;
    contract_delete_of_an_unknown_server_is_ok(registry, world).await;
    contract_delete_is_all_or_nothing(registry, world).await;
    contract_delete_clears_the_legacy_row(registry, world).await;
}

/// The list is one cluster's, oldest first; a server is read by its id; an unknown cluster and server are empty and `None`.
pub async fn contract_reads(registry: &dyn ServerRegistry, world: &dyn RegistryFixture) {
    let (c1, c2) = (world.cluster().await, world.cluster().await);
    let a = world.server(c1, "reads-a").await;
    let b = world.server(c1, "reads-b").await;
    let other = world.server(c2, "reads-other").await;
    let c = world.server(c1, "reads-c").await;
    let listed = registry.list_by_cluster(c1).await.expect("the list");
    assert_eq!(
        listed.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![a, b, c],
        "the list holds the servers of the cluster, oldest first, and no other cluster's"
    );
    assert_eq!(
        registry.list_by_cluster(c2).await.expect("the list").len(),
        1,
        "another cluster's list is its own"
    );
    assert!(
        registry
            .list_by_cluster(unknown())
            .await
            .expect("an unknown cluster")
            .is_empty(),
        "an unknown cluster is an empty list"
    );
    let found = registry.get(b).await.expect("one").expect("the server");
    assert_eq!(
        (found.id, found.cluster_id, found.name.as_str()),
        (b, c1, "reads-b")
    );
    assert_eq!(found.ingest_mode, "Active", "a new server ingests");
    assert!(!found.platform_paused && found.alias.is_none());
    assert_eq!(
        registry
            .get(other)
            .await
            .expect("one")
            .expect("the server")
            .cluster_id,
        c2
    );
    assert!(
        registry
            .get(unknown())
            .await
            .expect("an unknown server")
            .is_none(),
        "an unknown server is None, not an error"
    );
}

/// A name or an ingest mode that is given is stored; the fields not given keep their values; the answer is the row after.
pub async fn contract_update_changes_only_what_is_given(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let id = world.server(cluster, "upd-before").await;
    let other = world.server(cluster, "upd-other").await;
    let renamed = registry
        .update(
            id,
            ServerUpdate {
                name: Some("upd-after".to_string()),
                ingest_mode: None,
                alias: AliasChange::Keep,
            },
        )
        .await
        .expect("update")
        .expect("the row");
    assert_eq!(renamed.name, "upd-after");
    assert_eq!(
        renamed.ingest_mode, "Active",
        "no mode given keeps the mode"
    );
    let moded = registry
        .update(
            id,
            ServerUpdate {
                name: None,
                ingest_mode: Some("Ignore".to_string()),
                alias: AliasChange::Keep,
            },
        )
        .await
        .expect("update")
        .expect("the row");
    assert_eq!(
        (moded.name.as_str(), moded.ingest_mode.as_str()),
        ("upd-after", "Ignore")
    );
    let stored = registry.get(id).await.expect("get").expect("row");
    assert!(
        same(&stored, &moded),
        "the answer of an update is the row as it stands"
    );
    let untouched = registry.get(other).await.expect("get").expect("row");
    assert_eq!(untouched.name, "upd-other", "another server is not touched");
    assert_eq!(untouched.ingest_mode, "Active");
}

/// The alias is kept, set and cleared as the change says, and an update that sets other fields keeps it.
pub async fn contract_alias_is_kept_set_and_cleared(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let id = world.server(cluster, "alias-server").await;
    let change = |name: Option<&str>, alias| ServerUpdate {
        name: name.map(str::to_string),
        ingest_mode: None,
        alias,
    };
    let set = registry
        .update(id, change(None, AliasChange::Set("the-alias".to_string())))
        .await
        .expect("set")
        .expect("row");
    assert_eq!(set.alias.as_deref(), Some("the-alias"));
    let kept = registry
        .update(id, change(Some("alias-renamed"), AliasChange::Keep))
        .await
        .expect("keep")
        .expect("row");
    assert_eq!(
        kept.alias.as_deref(),
        Some("the-alias"),
        "a rename keeps the alias"
    );
    assert_eq!(
        kept.name, "alias-renamed",
        "the clearing statement and the keeping one both rename"
    );
    let cleared = registry
        .update(id, change(Some("alias-cleared"), AliasChange::Clear))
        .await
        .expect("clear")
        .expect("row");
    assert_eq!(cleared.alias, None, "Clear stores NULL");
    assert_eq!(
        cleared.name, "alias-cleared",
        "a clearing update still renames"
    );
    let again = registry
        .update(id, change(None, AliasChange::Clear))
        .await
        .expect("clear again")
        .expect("row");
    assert_eq!(again.alias, None);
    assert_eq!(again.name, "alias-cleared");
}

/// An update that gives nothing changes nothing and answers the row; an unknown server is `None`.
pub async fn contract_update_of_nothing_and_of_an_unknown_server(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let id = world.server(cluster, "nothing").await;
    let before = registry.get(id).await.expect("get").expect("row");
    let after = registry
        .update(
            id,
            ServerUpdate {
                name: None,
                ingest_mode: None,
                alias: AliasChange::Keep,
            },
        )
        .await
        .expect("update")
        .expect("the row is answered");
    assert!(
        same(&before, &after),
        "an update that gives nothing changes nothing"
    );
    for alias in [
        AliasChange::Keep,
        AliasChange::Set("x".to_string()),
        AliasChange::Clear,
    ] {
        assert!(
            registry
                .update(
                    unknown(),
                    ServerUpdate {
                        name: Some("ghost".to_string()),
                        ingest_mode: None,
                        alias,
                    },
                )
                .await
                .expect("an unknown server")
                .is_none(),
            "an unknown server is None for every shape of the update"
        );
    }
}

/// The pause is stored and answered both ways; an unknown server is `None`; other servers are not paused.
pub async fn contract_pause(registry: &dyn ServerRegistry, world: &dyn RegistryFixture) {
    let cluster = world.cluster().await;
    let id = world.server(cluster, "pause-me").await;
    let other = world.server(cluster, "pause-not-me").await;
    let paused = registry
        .set_platform_paused(id, true)
        .await
        .expect("pause")
        .expect("row");
    assert!(paused.platform_paused);
    assert!(
        registry
            .get(id)
            .await
            .expect("get")
            .expect("row")
            .platform_paused
    );
    assert!(
        !registry
            .get(other)
            .await
            .expect("get")
            .expect("row")
            .platform_paused,
        "another server stays unpaused"
    );
    let back = registry
        .set_platform_paused(id, false)
        .await
        .expect("unpause")
        .expect("row");
    assert!(!back.platform_paused);
    assert!(
        registry
            .set_platform_paused(unknown(), true)
            .await
            .expect("an unknown server")
            .is_none()
    );
}

/// A delete takes the server, its incidents with their events and its reconnect code, and nothing of another server.
pub async fn contract_delete_takes_the_dependents_and_only_them(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let victim = world.server(cluster, "victim").await;
    let neighbour = world.server(cluster, "neighbour").await;
    for server in [victim, neighbour] {
        world.incident(server, 2).await;
        world.incident(server, 1).await;
        world.reconnect_code(server).await;
    }
    assert_eq!(
        world.held(victim).await,
        Held {
            server: true,
            incidents: 2,
            events: 3,
            codes: 1,
            legacy: 0
        }
    );
    registry.delete(victim).await.expect("the delete");
    assert_eq!(
        world.held(victim).await,
        Held {
            server: false,
            incidents: 0,
            events: 0,
            codes: 0,
            legacy: 0
        },
        "the server, its incidents, their events and its code are gone"
    );
    assert!(registry.get(victim).await.expect("get").is_none());
    assert_eq!(
        world.held(neighbour).await,
        Held {
            server: true,
            incidents: 2,
            events: 3,
            codes: 1,
            legacy: 0
        },
        "another server's rows are not touched"
    );
    let left = registry.list_by_cluster(cluster).await.expect("list");
    assert_eq!(
        left.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![neighbour]
    );
}

/// Deleting what is not there is not an error (the route answers 204 as it always did).
pub async fn contract_delete_of_an_unknown_server_is_ok(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let keep = world.server(cluster, "keep").await;
    registry
        .delete(unknown())
        .await
        .expect("nothing to delete is not an error");
    let victim = world.server(cluster, "twice").await;
    registry.delete(victim).await.expect("the first delete");
    registry
        .delete(victim)
        .await
        .expect("the second delete finds nothing");
    assert!(
        world.held(keep).await.server,
        "the other server is still there"
    );
}

/// A failing step undoes every step before it: the server, the incidents, the events and the code all stay.
pub async fn contract_delete_is_all_or_nothing(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    for step in [
        DeleteStep::Events,
        DeleteStep::Incidents,
        DeleteStep::Code,
        DeleteStep::Server,
    ] {
        let server = world.server(cluster, &format!("atomic-{step:?}")).await;
        world.incident(server, 2).await;
        world.reconnect_code(server).await;
        world.legacy_row(server).await;
        let before = world.held(server).await;
        assert_eq!(before.legacy, 1, "the legacy row is seeded");
        world.break_step(step).await;
        let failed = registry.delete(server).await;
        world.repair().await;
        assert!(
            failed.is_err(),
            "a delete whose {step:?} step fails is an error"
        );
        assert_eq!(
            world.held(server).await,
            before,
            "a delete that failed at {step:?} left a part of the server behind or took one (the legacy row included)"
        );
        registry.delete(server).await.expect("the repaired delete");
        assert!(!world.held(server).await.server);
    }
}

/// A leftover row of the legacy table that blocks the server's row goes with it (when the table is there).
pub async fn contract_delete_clears_the_legacy_row(
    registry: &dyn ServerRegistry,
    world: &dyn RegistryFixture,
) {
    let cluster = world.cluster().await;
    let server = world.server(cluster, "legacy").await;
    world.legacy_row(server).await;
    assert_eq!(world.held(server).await.legacy, 1);
    registry
        .delete(server)
        .await
        .expect("the delete clears the row that blocks it");
    let held = world.held(server).await;
    assert_eq!((held.server, held.legacy), (false, 0));
}

/// An id nobody made (the application crate has no random source).
fn unknown() -> Uuid {
    Uuid::from_u128(0xdead_beef_0000_0000_0000_0000_0000_0002)
}
