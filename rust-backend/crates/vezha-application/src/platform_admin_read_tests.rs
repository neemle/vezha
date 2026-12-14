//! The platform-admin read port (VEZHA-29 S-RAW-9): the contract suite on the double (with a metrics database and without one), the
//! "not wired" answers, the scripted failure of the double, the pure function that decides which licence a listed server holds, and proof
//! that the contract suite turns RED against an implementation that breaks a line of it (the plants: eighteen wrappers over the double,
//! each with ONE flaw): accounts newest first, a total that is the page, a LIKE wildcard in the search, a flipped tie breaker, an unsorted
//! servers list, a deleted account that is listed, a paused licence that counts as active, no latest incident, a pending label that is never
//! set, a window that is too wide, licences and geo blocks in the wrong order, a level counted twice, a servers list that ignores its owner
//! filter, the servers of every cluster, an upper bound that is dropped, a page past the end with no total, and an unwired metrics count.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::Day;

use std::collections::HashMap;

use crate::platform_admin_read::{
    AdminAccount, AdminCluster, AdminGeoBlock, AdminGlobalGeoBlock, AdminServerFilter,
    AdminServerList, ClusterServers, CustomerFilter, CustomerLicence, CustomerPageQuery,
    CustomerRow, EntityCounts, LatestIncident, ListedAssignment, ListedAssignments, LiveAccount,
    PlatformAdminRead, PlatformTotals, ServerAssignment, ServerScope, ServerSort, SortDirection,
    listed_licences,
};
use crate::testing::{
    Doubles, InMemoryPlatformAdminRead, ManualClock, block_on, day_after,
    port_contract_platform_admin_read,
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

fn double() -> InMemoryPlatformAdminRead {
    InMemoryPlatformAdminRead::new(Arc::new(ManualClock::at_unix(1_798_761_600)))
}

#[test]
fn the_contract_passes_on_the_double_and_on_the_double_behind_ports() {
    let store = double();
    block_on(port_contract_platform_admin_read(&store, &store));
    let doubles = Doubles::new();
    let ports = doubles.ports();
    block_on(port_contract_platform_admin_read(
        ports.platform_admin_read.as_ref(),
        doubles.platform_admin_read.as_ref(),
    ));
}

#[test]
fn the_contract_passes_on_a_double_without_a_metrics_database() {
    let store =
        InMemoryPlatformAdminRead::without_metrics(Arc::new(ManualClock::at_unix(1_798_761_600)));
    block_on(port_contract_platform_admin_read(&store, &store));
}

#[test]
fn an_unwired_port_names_itself_and_the_operation() {
    let ports = Ports::unwired(Arc::new(ManualClock::at_unix(0)));
    let port = ports.platform_admin_read.as_ref();
    let nw = |operation| {
        RepoError::NotWired(NotWired {
            port: "platform_admin_read",
            operation,
        })
    };
    block_on(async {
        assert_eq!(port.ping().await.unwrap_err(), nw("ping"));
        assert_eq!(
            port.platform_totals().await.unwrap_err(),
            nw("platform_totals")
        );
        assert_eq!(port.entity_counts().await.unwrap_err(), nw("entity_counts"));
        assert_eq!(
            port.servers_by_license().await.unwrap_err(),
            nw("servers_by_license")
        );
        assert_eq!(
            port.latest_incidents(&[]).await.unwrap_err(),
            nw("latest_incidents")
        );
        assert_eq!(
            port.cluster_servers(ServerScope::All).await.unwrap_err(),
            nw("cluster_servers")
        );
        assert_eq!(
            port.count_customers(&CustomerFilter::default())
                .await
                .unwrap_err(),
            nw("count_customers")
        );
        assert_eq!(
            port.online_servers(120).await.unwrap_err(),
            nw("online_servers")
        );
        assert_eq!(port.list_accounts().await.unwrap_err(), nw("list_accounts"));
        assert_eq!(port.live_accounts().await.unwrap_err(), nw("live_accounts"));
        assert_eq!(
            port.list_clusters(None).await.unwrap_err(),
            nw("list_clusters")
        );
        assert_eq!(
            port.list_servers(AdminServerFilter::default(), ServerSort::default())
                .await
                .unwrap_err(),
            nw("list_servers")
        );
        assert_eq!(
            port.server_assignments(Uuid::nil()).await.unwrap_err(),
            nw("server_assignments")
        );
        assert_eq!(
            port.customer_licences(Uuid::nil()).await.unwrap_err(),
            nw("customer_licences")
        );
        assert_eq!(
            port.geo_blocks_of(Uuid::nil()).await.unwrap_err(),
            nw("geo_blocks_of")
        );
        assert_eq!(
            port.global_geo_blocks().await.unwrap_err(),
            nw("global_geo_blocks")
        );
    });
}

#[test]
fn a_scripted_failure_fails_every_call_and_changes_nothing() {
    let store = double();
    block_on(async {
        store.fail_with(Some(RepoError::Unavailable("down".into())));
        assert!(matches!(store.ping().await, Err(RepoError::Unavailable(_))));
        assert!(matches!(
            store.list_accounts().await,
            Err(RepoError::Unavailable(_))
        ));
        assert!(matches!(
            store.global_geo_blocks().await,
            Err(RepoError::Unavailable(_))
        ));
        store.fail_with(None);
        store.ping().await.expect("the store answers again");
        assert!(store.list_accounts().await.unwrap().is_empty());
    });
}

fn assignment(
    server: Uuid,
    licence: Uuid,
    level: &str,
    start: i64,
    end: i64,
    activates: i64,
) -> (ListedAssignment, Day) {
    let today = crate::testing::day_of(
        vezha_domain::datetime::from_unix(1_798_761_600, 0).expect("an instant"),
    );
    (
        ListedAssignment {
            server_id: server,
            license_id: licence,
            level: level.to_string(),
            start_date: day_after(today, start),
            end_date: day_after(today, end),
            is_active: true,
            paused: false,
            deleted: false,
            activates_at: day_after(today, activates),
            deactivated: false,
        },
        today,
    )
}

/// The licence a server holds is the FIRST of its newest-first assignments that is in force: a pending one, an ended licence, a paused or
/// a deleted one, a deactivated assignment are skipped; a server that holds none is absent; no assignment at all is no answer.
#[test]
fn the_held_licence_is_the_first_assignment_in_force() {
    let (server, other, empty) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let (a, b, c, d) = (
        Uuid::from_u128(11),
        Uuid::from_u128(12),
        Uuid::from_u128(13),
        Uuid::from_u128(14),
    );
    let (pending, today) = assignment(server, a, "Level720", -5, 30, 3);
    let (ended, _) = assignment(server, b, "Total", -100, -1, -2);
    let (held, _) = assignment(server, c, "360", -50, 12, -3);
    let (older, _) = assignment(server, d, "Level360", -50, 40, -50);
    let mut paused = assignment(other, a, "Level360", -5, 30, -1).0;
    paused.paused = true;
    let mut deactivated = assignment(other, b, "Level360", -5, 30, -2).0;
    deactivated.deactivated = true;
    let facts = ListedAssignments {
        db_date: Some(today),
        rows: vec![pending, ended, held, older, paused, deactivated],
    };
    let got = listed_licences(&facts);
    assert_eq!(got.len(), 1, "the second server holds nothing: {got:?}");
    assert_eq!(got[&server].license_id, c);
    assert_eq!(got[&server].level, "360", "the level is as stored");
    assert_eq!(got[&server].days_remaining, 12);
    assert!(!got.contains_key(&other) && !got.contains_key(&empty));
    assert!(
        listed_licences(&ListedAssignments {
            db_date: None,
            rows: Vec::new()
        })
        .is_empty()
    );
}

// -- the contract turns red on a broken implementation ------------------------------------------------------------------------

/// What the broken implementation gets wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flaw {
    /// The list of accounts is newest first.
    AccountsNewestFirst,
    /// The count of the customers stops at five.
    TotalIsCapped,
    /// The search treats `_` and `%` as the LIKE wildcards they are in SQL.
    WildcardSearch,
    /// A descending servers list reverses the tie breakers too.
    DescendingFlipsTheTies,
    /// The servers list has one order whatever the key.
    ServersUnsorted,
    /// The customers list always admits the deleted accounts.
    DeletedAreAdmitted,
    /// A cluster counts a paused licence of its owner as active.
    PausedCountsAsActive,
    /// No cluster has a latest incident.
    NoLatestIncident,
    /// An assignment is never pending.
    NeverPending,
    /// The online count looks a hundred times too far back.
    WindowTooWide,
    /// The licences of a customer come oldest first.
    LicencesOldestFirst,
    /// The geo blocks of a customer come newest first.
    GeoNewestFirst,
    /// The dashboard lists a licence level twice.
    LevelTwice,
    /// The servers list does not filter by owner.
    OwnerFilterIgnored,
    /// The clusters list answers the servers of EVERY cluster.
    ServersOfEveryCluster,
    /// The customers list does not honour `to`.
    UpperBoundDropped,
    /// The count of the customers counts the deleted accounts, the page does not.
    CountCountsDeleted,
    /// The live accounts are the accounts of the list in the other order of ids (it repeats the first one).
    LiveAccountsRepeat,
}

struct Flawed {
    flaw: Flaw,
    inner: InMemoryPlatformAdminRead,
}

fn has(flaw: Flaw, wanted: Flaw) -> bool {
    flaw == wanted
}

impl Flawed {
    /// The filter as the broken implementation reads it: the wildcard and the dropped bound live in both the count and the page.
    fn flawed_filter(&self, filter: &CustomerFilter) -> CustomerFilter {
        let mut asked = filter.clone();
        if has(self.flaw, Flaw::WildcardSearch) {
            // `tag_` finds `tag@..`: the wildcard stands for any character, so the text before it is what is searched
            if let Some(search) = asked.search.as_mut() {
                while search.ends_with(['_', '%']) {
                    search.pop();
                }
            }
        }
        if has(self.flaw, Flaw::UpperBoundDropped) {
            asked.to = None;
        }
        asked
    }
}

#[async_trait]
impl PlatformAdminRead for Flawed {
    async fn ping(&self) -> Result<(), RepoError> {
        self.inner.ping().await
    }

    async fn platform_totals(&self) -> Result<PlatformTotals, RepoError> {
        self.inner.platform_totals().await
    }

    async fn entity_counts(&self) -> Result<EntityCounts, RepoError> {
        self.inner.entity_counts().await
    }

    async fn servers_by_license(&self) -> Result<Vec<(String, i64)>, RepoError> {
        let mut levels = self.inner.servers_by_license().await?;
        if has(self.flaw, Flaw::LevelTwice) {
            let again = levels.clone();
            levels.extend(again);
        }
        Ok(levels)
    }

    async fn online_servers(&self, within_secs: u32) -> Result<i64, RepoError> {
        let within = if has(self.flaw, Flaw::WindowTooWide) {
            within_secs.saturating_mul(100)
        } else {
            within_secs
        };
        self.inner.online_servers(within).await
    }

    async fn list_accounts(&self) -> Result<Vec<AdminAccount>, RepoError> {
        let mut rows = self.inner.list_accounts().await?;
        if has(self.flaw, Flaw::AccountsNewestFirst) {
            rows.reverse();
        }
        Ok(rows)
    }

    async fn live_accounts(&self) -> Result<Vec<LiveAccount>, RepoError> {
        let mut rows = self.inner.live_accounts().await?;
        if has(self.flaw, Flaw::LiveAccountsRepeat)
            && let Some(first) = rows.first().cloned()
        {
            rows.push(first);
        }
        Ok(rows)
    }

    async fn list_clusters(&self, owner: Option<Uuid>) -> Result<Vec<AdminCluster>, RepoError> {
        let mut list = self.inner.list_clusters(owner).await?;
        if has(self.flaw, Flaw::PausedCountsAsActive) {
            for cluster in &mut list {
                cluster.active_license_count += 1;
            }
        }
        Ok(list)
    }

    async fn latest_incidents(
        &self,
        clusters: &[Uuid],
    ) -> Result<HashMap<Uuid, LatestIncident>, RepoError> {
        if has(self.flaw, Flaw::NoLatestIncident) {
            return Ok(HashMap::new());
        }
        self.inner.latest_incidents(clusters).await
    }

    async fn cluster_servers(&self, scope: ServerScope) -> Result<ClusterServers, RepoError> {
        let scope = if has(self.flaw, Flaw::ServersOfEveryCluster) {
            ServerScope::All
        } else {
            scope
        };
        self.inner.cluster_servers(scope).await
    }

    async fn list_servers(
        &self,
        filter: AdminServerFilter,
        sort: ServerSort,
    ) -> Result<AdminServerList, RepoError> {
        let filter = if has(self.flaw, Flaw::OwnerFilterIgnored) {
            AdminServerFilter {
                owner: None,
                ..filter
            }
        } else {
            filter
        };
        let mut list = self.inner.list_servers(filter, sort).await?;
        if has(self.flaw, Flaw::DescendingFlipsTheTies) && sort.direction == SortDirection::Desc {
            list.servers.reverse();
        }
        if has(self.flaw, Flaw::ServersUnsorted) {
            list.servers.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(list)
    }

    async fn server_assignments(&self, server: Uuid) -> Result<Vec<ServerAssignment>, RepoError> {
        let mut rows = self.inner.server_assignments(server).await?;
        if has(self.flaw, Flaw::NeverPending) {
            for row in &mut rows {
                row.is_pending_today = false;
            }
        }
        Ok(rows)
    }

    async fn count_customers(&self, filter: &CustomerFilter) -> Result<i64, RepoError> {
        let mut asked = self.flawed_filter(filter);
        if has(self.flaw, Flaw::CountCountsDeleted) {
            asked.include_deleted = true;
        }
        let total = self.inner.count_customers(&asked).await?;
        Ok(if has(self.flaw, Flaw::TotalIsCapped) {
            total.min(5)
        } else {
            total
        })
    }

    async fn list_customers(
        &self,
        query: &CustomerPageQuery,
    ) -> Result<Vec<CustomerRow>, RepoError> {
        let mut asked = query.clone();
        asked.filter = self.flawed_filter(&query.filter);
        if has(self.flaw, Flaw::DeletedAreAdmitted) {
            asked.filter.include_deleted = true;
        }
        self.inner.list_customers(&asked).await
    }

    async fn customer_licences(&self, customer: Uuid) -> Result<Vec<CustomerLicence>, RepoError> {
        let mut rows = self.inner.customer_licences(customer).await?;
        if has(self.flaw, Flaw::LicencesOldestFirst) {
            rows.reverse();
        }
        Ok(rows)
    }

    async fn geo_blocks_of(&self, customer: Uuid) -> Result<Vec<AdminGeoBlock>, RepoError> {
        let mut rows = self.inner.geo_blocks_of(customer).await?;
        if has(self.flaw, Flaw::GeoNewestFirst) {
            rows.reverse();
        }
        Ok(rows)
    }

    async fn global_geo_blocks(&self) -> Result<Vec<AdminGlobalGeoBlock>, RepoError> {
        self.inner.global_geo_blocks().await
    }
}

/// Every flaw, the section of the contract that must catch it and a word of its message.
const FLAWS: [(Flaw, &str); 18] = [
    (Flaw::AccountsNewestFirst, "oldest first"),
    (Flaw::TotalIsCapped, "total of what the filter admits"),
    (Flaw::WildcardSearch, "means itself"),
    (Flaw::DescendingFlipsTheTies, "desc"),
    (Flaw::ServersUnsorted, "asc"),
    (Flaw::DeletedAreAdmitted, "deleted account is not admitted"),
    (Flaw::PausedCountsAsActive, "ACTIVE licences"),
    (Flaw::NoLatestIncident, "latest"),
    (Flaw::NeverPending, "pending"),
    (Flaw::WindowTooWide, "within the window"),
    (Flaw::LicencesOldestFirst, "newest first"),
    (Flaw::GeoNewestFirst, "oldest first"),
    (Flaw::LevelTwice, "once per level"),
    (Flaw::OwnerFilterIgnored, "owner filter"),
    (Flaw::ServersOfEveryCluster, "LISTED clusters"),
    (Flaw::UpperBoundDropped, "inclusive"),
    (Flaw::CountCountsDeleted, "total of what the filter admits"),
    (Flaw::LiveAccountsRepeat, "never names a deleted account"),
];

#[test]
fn the_contract_is_red_on_every_planted_flaw() {
    for (flaw, word) in FLAWS {
        let store = Arc::new(Flawed {
            flaw,
            inner: double(),
        });
        let fixture = store.clone();
        // the fixture is the inner double: the flawed port reads what the double was given
        let run = {
            let store = store.clone();
            move || {
                block_on(port_contract_platform_admin_read(
                    store.as_ref(),
                    &Via(fixture),
                ));
            }
        };
        let message = panic_text(run);
        let message = message
            .unwrap_or_else(|| panic!("the contract passed on a port with the flaw {flaw:?}"));
        assert!(
            message.contains(word),
            "the flaw {flaw:?} was caught, but by `{message}`, which does not say `{word}`"
        );
    }
}

/// The fixture of a flawed port: the double inside it.
struct Via(Arc<Flawed>);

use crate::testing::contract_platform_admin_read::{
    AccountSpec, AdminLicenceSpec, AdminReadFixture, ClusterSpec, ServerSpec,
};

#[async_trait]
impl AdminReadFixture for Via {
    async fn tag(&self) -> String {
        self.0.inner.tag().await
    }
    async fn today(&self) -> Day {
        self.0.inner.today().await
    }
    async fn account(&self, tag: &str, spec: &AccountSpec) -> Uuid {
        self.0.inner.account(tag, spec).await
    }
    async fn cluster(&self, owner: Uuid, spec: &ClusterSpec) -> Uuid {
        self.0.inner.cluster(owner, spec).await
    }
    async fn server(&self, cluster: Uuid, spec: &ServerSpec) -> Uuid {
        self.0.inner.server(cluster, spec).await
    }
    async fn licence(&self, customer: Uuid, spec: &AdminLicenceSpec) -> Uuid {
        self.0.inner.licence(customer, spec).await
    }
    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
        created_minutes: i64,
    ) {
        self.0
            .inner
            .assign(server, licence, activates, deactivated, created_minutes)
            .await
    }
    async fn incident(
        &self,
        cluster: Uuid,
        title: &str,
        created_minutes: i64,
        started_minutes: Option<i64>,
        ended_minutes: Option<i64>,
    ) {
        self.0
            .inner
            .incident(
                cluster,
                title,
                created_minutes,
                started_minutes,
                ended_minutes,
            )
            .await
    }
    async fn alert_rule(&self, cluster: Uuid, user: Uuid) {
        self.0.inner.alert_rule(cluster, user).await
    }
    async fn geo_block(&self, customer: Uuid, level: &str, code: &str, created_minutes: i64) {
        self.0
            .inner
            .geo_block(customer, level, code, created_minutes)
            .await
    }
    async fn global_geo_block(
        &self,
        level: &str,
        code: &str,
        block_type: &str,
        created_minutes: i64,
    ) {
        self.0
            .inner
            .global_geo_block(level, code, block_type, created_minutes)
            .await
    }
    async fn metric_sample(&self, server_key: &str, secs_ago: i64) -> bool {
        self.0.inner.metric_sample(server_key, secs_ago).await
    }
    fn has_metrics(&self) -> bool {
        self.0.inner.has_metrics()
    }
}
