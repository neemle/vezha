//! The contract suite of the platform-admin read port (VEZHA-29 S-RAW-9): `port_contract_platform_admin_read(port, fixture)`, the
//! checks every implementation must pass. It runs against the in-memory double in this crate's tests and, unchanged, against the
//! Postgres adapter on a disposable database (the adapter's `tests/platform_admin_read_contract.rs`, database tier): a double and an
//! adapter that disagree on one line are a bug in one of them. The sections are separate functions (`contract_*`), each on rows of its
//! own, so a plant that breaks one rule names the section that caught it.
//!
//! A section never asserts an absolute count of a shared table (the real database is one for the whole run): it counts the CHANGE a row
//! it made brings, and finds its own rows by a tag in the address of its accounts (the tag is unique per call of the fixture).
//!
//! The suite needs what the port only reads: accounts, clusters, servers, licences, assignments, incidents, alert rules, geo blocks and
//! metric samples, with their instants (minutes from a fixed base: the contract never reads the wall clock) and the dates of a licence
//! relative to the STORE's today. Those are the [`AdminReadFixture`], one per implementation.

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Day, Timestamp};

use crate::platform_admin_read::{
    AdminServerFilter, CustomerFilter, CustomerPageQuery, CustomerSortField, PlatformAdminRead,
    ServerScope, ServerSort, ServerSortKey, SortDirection, listed_licences,
};

/// An id no fixture ever makes (the double counts up from 1, the real fixture draws random ones): "an unknown account, server or owner".
pub const UNKNOWN: Uuid = Uuid::from_u128(0xdead_beef_0000_0000_0000_0000_0000_0001);

/// The fixed base of every stored instant of the suite, 2026-01-01T00:00:00Z.
pub const BASE_UNIX: i64 = 1_767_225_600;

/// The instant `minutes` after the base.
pub fn at_minutes(minutes: i64) -> Timestamp {
    datetime::from_unix(BASE_UNIX + minutes * 60, 0).expect("an instant in range")
}

/// The UTC day of an instant (the domain's own helper is test-only in the domain crate, which this crate cannot switch on).
pub fn day_of(t: Timestamp) -> Day {
    datetime::parse_day(&datetime::to_rfc3339(t)[..10]).expect("an instant has a day")
}

/// `day` moved by `days` (negative moves back).
pub fn day_after(day: Day, days: i64) -> Day {
    day_of(datetime::plus_seconds(
        datetime::end_of_day(day),
        days * 86_400,
    ))
}

/// An account, as a fixture writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSpec {
    /// The part of the address before the tag.
    pub local: String,
    /// The display name.
    pub name: String,
    /// The stored platform-admin flag.
    pub is_admin: bool,
    /// `created_at`, minutes after the base.
    pub created_minutes: i64,
    /// `license_level`.
    pub level: String,
    /// `license_expires_at` is set (to a fixed instant).
    pub expires: bool,
    /// `platform_paused`.
    pub paused: bool,
    /// `blocked_at` is set.
    pub blocked: bool,
    /// `deleted_at` is set.
    pub deleted: bool,
    /// `ip_mismatch_policy`.
    pub policy: String,
}

impl AccountSpec {
    /// A live account called `name` made `created_minutes` after the base, with the default level and policy.
    pub fn named(name: &str, created_minutes: i64) -> Self {
        AccountSpec {
            local: name.to_ascii_lowercase(),
            name: name.to_string(),
            is_admin: false,
            created_minutes,
            level: "Total".to_string(),
            expires: false,
            paused: false,
            blocked: false,
            deleted: false,
            policy: "Allow".to_string(),
        }
    }
}

/// A cluster, as a fixture writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterSpec {
    /// The name.
    pub name: String,
    /// `created_at`, minutes after the base.
    pub created_minutes: i64,
    /// `selected_charts_json`.
    pub charts: Option<String>,
}

impl ClusterSpec {
    /// A cluster called `name`.
    pub fn named(name: &str, created_minutes: i64) -> Self {
        ClusterSpec {
            name: name.to_string(),
            created_minutes,
            charts: None,
        }
    }
}

/// A server, as a fixture writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSpec {
    /// The name.
    pub name: String,
    /// The alias.
    pub alias: Option<String>,
    /// What the agent reported.
    pub hostname: Option<String>,
    /// What the agent reported.
    pub os: Option<String>,
    /// `platform_paused`.
    pub paused: bool,
    /// `ip_stick_mode`.
    pub ip_stick: bool,
    /// `ingest_mode`.
    pub ingest_mode: String,
    /// `pinned_ip`.
    pub pinned_ip: Option<String>,
    /// `created_at`, minutes after the base.
    pub created_minutes: i64,
    /// `last_seen_at`, minutes after the base.
    pub last_seen_minutes: Option<i64>,
}

impl ServerSpec {
    /// A server called `name`, host `<name>.test`, linux, active, no alias.
    pub fn named(name: &str, created_minutes: i64) -> Self {
        ServerSpec {
            name: name.to_string(),
            alias: None,
            hostname: Some(format!("{name}.test")),
            os: Some("linux".to_string()),
            paused: false,
            ip_stick: true,
            ingest_mode: "Active".to_string(),
            pinned_ip: None,
            created_minutes,
            last_seen_minutes: None,
        }
    }
}

/// A licence, as a fixture writes it; the days are offsets from the STORE's today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminLicenceSpec {
    /// The level, as stored.
    pub level: String,
    /// `start_date`, days from today.
    pub start: i64,
    /// `end_date`, days from today.
    pub end: i64,
    /// `paused_at` is set.
    pub paused: bool,
    /// `cancelled_at` is set (and `is_active` cleared, as a cancel does).
    pub cancelled: bool,
    /// `deleted_at` is set.
    pub deleted: bool,
    /// `created_at`, minutes after the base.
    pub created_minutes: i64,
}

impl AdminLicenceSpec {
    /// A licence of `level` in force from 10 days ago to 20 days ahead, made `created_minutes` after the base.
    pub fn in_force(level: &str, created_minutes: i64) -> Self {
        AdminLicenceSpec {
            level: level.to_string(),
            start: -10,
            end: 20,
            paused: false,
            cancelled: false,
            deleted: false,
            created_minutes,
        }
    }
}

/// What the contract needs from the environment of the implementation under test.
#[async_trait]
pub trait AdminReadFixture: Send + Sync {
    /// A tag unique to this call, lower-case letters and digits only: it goes into the address of every account of a section.
    async fn tag(&self) -> String;
    /// The store's `CURRENT_DATE`.
    async fn today(&self) -> Day;
    /// An account with the address `<local>.<tag>@admin-read.test`.
    async fn account(&self, tag: &str, spec: &AccountSpec) -> Uuid;
    /// A cluster of `owner`.
    async fn cluster(&self, owner: Uuid, spec: &ClusterSpec) -> Uuid;
    /// A server in `cluster`.
    async fn server(&self, cluster: Uuid, spec: &ServerSpec) -> Uuid;
    /// A licence of `customer` (created by the customer: the real table has a foreign key to the issuer).
    async fn licence(&self, customer: Uuid, spec: &AdminLicenceSpec) -> Uuid;
    /// A licence assignment: from `activates` days from today, deactivated `deactivated` days from today, created `created_minutes` after the base.
    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
        created_minutes: i64,
    );
    /// An incident of a cluster.
    async fn incident(
        &self,
        cluster: Uuid,
        title: &str,
        created_minutes: i64,
        started_minutes: Option<i64>,
        ended_minutes: Option<i64>,
    );
    /// An alert rule of a cluster, made by `user`.
    async fn alert_rule(&self, cluster: Uuid, user: Uuid);
    /// A geo block of a customer, `created_minutes` after the base.
    async fn geo_block(&self, customer: Uuid, level: &str, code: &str, created_minutes: i64);
    /// A platform geo block, `created_minutes` after the base.
    async fn global_geo_block(
        &self,
        level: &str,
        code: &str,
        block_type: &str,
        created_minutes: i64,
    );
    /// A metric sample of the metrics database, recorded `secs_ago` seconds ago, of the server called `server_key`. `false` when this
    /// implementation has no metrics database.
    async fn metric_sample(&self, server_key: &str, secs_ago: i64) -> bool;
    /// Does this fixture's port have a metrics database?
    fn has_metrics(&self) -> bool;
}

fn page(
    tag: &str,
    sort: CustomerSortField,
    direction: SortDirection,
    limit: i64,
    offset: i64,
) -> CustomerPageQuery {
    CustomerPageQuery {
        filter: CustomerFilter {
            search: Some(tag.to_string()),
            from: None,
            to: None,
            include_deleted: false,
        },
        sort,
        direction,
        limit,
        offset,
    }
}

/// The total and the page, as the route reads them.
struct CustomerView {
    total: i64,
    rows: Vec<crate::platform_admin_read::CustomerRow>,
}

/// The whole suite. `port` is the implementation, `fixture` its environment.
pub async fn port_contract_platform_admin_read(
    port: &dyn PlatformAdminRead,
    fixture: &dyn AdminReadFixture,
) {
    contract_ping(port).await;
    contract_accounts(port, fixture).await;
    contract_counts(port, fixture).await;
    contract_clusters(port, fixture).await;
    contract_servers(port, fixture).await;
    contract_assignments(port, fixture).await;
    contract_customers(port, fixture).await;
    contract_customer_ties(port, fixture).await;
    contract_customer_licences(port, fixture).await;
    contract_geo(port, fixture).await;
    contract_online(port, fixture).await;
}

/// Every sort of the customers list is a TOTAL order (VEZHA-29 S-RAW-9b, F-5 of the S-RAW-9 QA): accounts that tie on the key (one instant
/// stamped on a bulk import, the same name, the same count) are in ONE position of the order, ascending by id, so a walk through the pages
/// meets each account exactly once and the pages put end to end are the one big page. The old statements ended every `ORDER BY` with one
/// key: two accounts with the same `created_at` could be on two pages or on none.
///
/// Eleven accounts with ONE name and ONE creation instant, a third of them owning a cluster (the counts tie in two groups): for each of the
/// six sorts in both directions, the pages of 3 and of 4 read to the end equal the page of 50, nobody twice, nobody missing, and every
/// neighbouring pair that ties on the key is in ascending id order.
async fn contract_customer_ties(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    for i in 0..11 {
        let mut spec = AccountSpec::named("Twin", 100);
        spec.local = format!("twin{i:02}");
        let id = fx.account(&tag, &spec).await;
        if i % 3 == 0 {
            fx.cluster(id, &ClusterSpec::named(&format!("twin-{i}"), 1))
                .await;
        }
    }
    use CustomerSortField::*;
    use SortDirection::*;
    for sort in [
        CreatedAt,
        Email,
        Name,
        ClusterCount,
        ServerCount,
        LicenseCount,
    ] {
        for direction in [Asc, Desc] {
            let read = |limit, offset| {
                let query = page(&tag, sort, direction, limit, offset);
                async move {
                    port.list_customers(&query).await.unwrap_or_else(|e| {
                        panic!("platform admin read: list_customers failed: {e}")
                    })
                }
            };
            let whole = read(50, 0).await;
            assert_eq!(
                whole.len(),
                11,
                "{sort:?} {direction:?}: the eleven twins are admitted"
            );
            let whole_ids: Vec<Uuid> = whole.iter().map(|r| r.id).collect();
            for size in [3_i64, 4] {
                let mut walked = Vec::new();
                let mut offset = 0;
                loop {
                    let rows = read(size, offset).await;
                    if rows.is_empty() {
                        break;
                    }
                    offset += rows.len() as i64;
                    walked.extend(rows.iter().map(|r| r.id));
                }
                assert_eq!(
                    walked, whole_ids,
                    "platform admin read: {sort:?} {direction:?}, pages of {size}: an account that ties is on one page, in one place"
                );
            }
            for pair in whole.windows(2) {
                let tie = match sort {
                    CreatedAt => pair[0].created_at == pair[1].created_at,
                    Email => false,
                    Name => pair[0].name == pair[1].name,
                    ClusterCount => pair[0].cluster_count == pair[1].cluster_count,
                    ServerCount => pair[0].server_count == pair[1].server_count,
                    LicenseCount => pair[0].license_count == pair[1].license_count,
                };
                if tie {
                    assert!(
                        pair[0].id < pair[1].id,
                        "platform admin read: {sort:?} {direction:?}: accounts that tie are listed by id, ascending"
                    );
                }
            }
        }
    }
}

async fn contract_ping(port: &dyn PlatformAdminRead) {
    port.ping()
        .await
        .unwrap_or_else(|e| panic!("platform admin read: ping failed: {e}"));
}

async fn contract_accounts(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let mut old = AccountSpec::named("Oldest", 10);
    old.is_admin = true;
    old.expires = true;
    old.level = "Level360".to_string();
    old.policy = "Deny".to_string();
    let a_old = fx.account(&tag, &old).await;
    let mut blocked = AccountSpec::named("Blocked", 20);
    blocked.blocked = true;
    blocked.paused = true;
    let a_blocked = fx.account(&tag, &blocked).await;
    let mut gone = AccountSpec::named("Gone", 30);
    gone.deleted = true;
    let a_gone = fx.account(&tag, &gone).await;
    let a_new = fx.account(&tag, &AccountSpec::named("Newest", 40)).await;

    let listed = port
        .list_accounts()
        .await
        .unwrap_or_else(|e| panic!("platform admin read: list_accounts failed: {e}"));
    let mine: Vec<_> = listed
        .iter()
        .filter(|a| a.email.contains(&format!(".{tag}@")))
        .collect();
    assert_eq!(
        mine.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![a_old, a_blocked, a_new],
        "platform admin read: list_accounts lists the live accounts, oldest first, a deleted one never ({a_gone} must be absent)"
    );
    let first = mine[0];
    assert_eq!(first.name, "Oldest");
    assert!(first.is_admin, "the stored platform-admin flag travels");
    assert_eq!(first.license_level, "Level360");
    assert!(first.license_expires_at.is_some());
    assert_eq!(first.ip_mismatch_policy, "Deny");
    assert_eq!(first.created_at, at_minutes(10));
    assert!(first.blocked_at.is_none() && !first.platform_paused);
    assert!(mine[1].blocked_at.is_some() && mine[1].platform_paused);
    assert!(mine[2].license_expires_at.is_none());
    // the listing is oldest first as a whole
    assert!(
        listed
            .windows(2)
            .all(|w| w[0].created_at <= w[1].created_at),
        "platform admin read: list_accounts is ordered by creation"
    );

    let live = port
        .live_accounts()
        .await
        .unwrap_or_else(|e| panic!("platform admin read: live_accounts failed: {e}"));
    let mut mine: Vec<_> = live
        .iter()
        .filter(|a| a.email.contains(&format!(".{tag}@")))
        .map(|a| a.id)
        .collect();
    mine.sort();
    let mut expected = vec![a_old, a_blocked, a_new];
    expected.sort();
    assert_eq!(
        mine, expected,
        "platform admin read: live_accounts never names a deleted account"
    );
    let named = live
        .iter()
        .find(|a| a.id == a_old)
        .unwrap_or_else(|| panic!("the oldest account is live"));
    assert!(named.email.starts_with("oldest.") && named.email.ends_with("@admin-read.test"));
}

async fn contract_counts(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let before = port.platform_totals().await.expect("totals");
    let dash_before = port.entity_counts().await.expect("entity counts");
    let mut admin = AccountSpec::named("Admin", 1);
    admin.is_admin = true;
    admin.level = format!("LevelX{tag}");
    let owner_a = fx.account(&tag, &admin).await;
    let mut deleted = AccountSpec::named("Deleted", 2);
    deleted.deleted = true;
    deleted.level = format!("LevelY{tag}");
    let owner_b = fx.account(&tag, &deleted).await;
    let c1 = fx.cluster(owner_a, &ClusterSpec::named("one", 1)).await;
    let c2 = fx.cluster(owner_a, &ClusterSpec::named("two", 2)).await;
    let c3 = fx.cluster(owner_b, &ClusterSpec::named("three", 3)).await;
    fx.server(c1, &ServerSpec::named("s1", 1)).await;
    fx.server(c1, &ServerSpec::named("s2", 2)).await;
    fx.server(c2, &ServerSpec::named("s3", 3)).await;
    fx.server(c3, &ServerSpec::named("s4", 4)).await;
    // a cluster without a server and an owner without a cluster add to the counts but to no level
    fx.cluster(owner_a, &ClusterSpec::named("empty", 4)).await;

    let after = port.platform_totals().await.expect("totals");
    assert_eq!(
        (
            after.users - before.users,
            after.clusters - before.clusters,
            after.servers - before.servers
        ),
        (2, 4, 4),
        "platform admin read: platform_totals counts every row (a deleted account too)"
    );
    let dash = port.entity_counts().await.expect("entity counts");
    assert_eq!(dash.users - dash_before.users, 2);
    assert_eq!(
        dash.admins - dash_before.admins,
        1,
        "the admins are the stored flag"
    );
    assert_eq!(dash.clusters - dash_before.clusters, 4);
    assert_eq!(dash.servers - dash_before.servers, 4);
    let levels = port.servers_by_license().await.expect("servers by license");
    let level = |name: &str| {
        levels
            .iter()
            .filter(|(l, _)| l == name)
            .map(|(_, n)| *n)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        level(&format!("LevelX{tag}")),
        vec![3],
        "platform admin read: the servers are counted by the level of the OWNER, once per level"
    );
    assert_eq!(level(&format!("LevelY{tag}")), vec![1]);
}

async fn contract_clusters(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let owner = fx.account(&tag, &AccountSpec::named("Owner", 1)).await;
    let other = fx.account(&tag, &AccountSpec::named("Other", 2)).await;
    let mut charts = ClusterSpec::named("bravo", 20);
    charts.charts = Some("[\"cpu\"]".to_string());
    let b = fx.cluster(owner, &charts).await;
    let a = fx.cluster(owner, &ClusterSpec::named("alpha", 30)).await;
    let o = fx.cluster(other, &ClusterSpec::named("other", 40)).await;
    // servers: alpha has two (named so the order by name is not the order of creation), bravo one, the other cluster one
    let a_z = fx.server(a, &ServerSpec::named("zulu", 1)).await;
    let a_m = fx.server(a, &ServerSpec::named("mike", 2)).await;
    let b_k = fx.server(b, &ServerSpec::named("kilo", 3)).await;
    let o_x = fx.server(o, &ServerSpec::named("xray", 4)).await;
    // the OWNER's licences: one in force, one paused, one cancelled, one deleted, one in force again (5 rows, 2 active)
    let l1 = fx
        .licence(owner, &AdminLicenceSpec::in_force("Level360", 1))
        .await;
    let mut paused = AdminLicenceSpec::in_force("Level360", 2);
    paused.paused = true;
    fx.licence(owner, &paused).await;
    let mut cancelled = AdminLicenceSpec::in_force("Level360", 3);
    cancelled.cancelled = true;
    fx.licence(owner, &cancelled).await;
    let mut deleted = AdminLicenceSpec::in_force("Level360", 4);
    deleted.deleted = true;
    fx.licence(owner, &deleted).await;
    fx.licence(owner, &AdminLicenceSpec::in_force("Total", 5))
        .await;
    fx.licence(other, &AdminLicenceSpec::in_force("Total", 6))
        .await;
    fx.assign(a_z, l1, -5, None, 1).await;
    // alert rules: three on alpha, none elsewhere
    for _ in 0..3 {
        fx.alert_rule(a, owner).await;
    }
    // incidents: bravo has two (the later one is the latest by creation, whatever its start), alpha none
    fx.incident(b, "first", 10, Some(11), Some(12)).await;
    fx.incident(b, "second", 20, None, None).await;

    let clusters = port
        .list_clusters(Some(owner))
        .await
        .unwrap_or_else(|e| panic!("platform admin read: list_clusters failed: {e}"));
    assert_eq!(
        clusters.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        vec!["alpha", "bravo"],
        "platform admin read: the clusters of the owner by name, the other owner's absent"
    );
    let alpha = &clusters[0];
    assert_eq!(alpha.id, a);
    assert_eq!(alpha.owner_id, owner);
    assert!(
        alpha.owner_email.starts_with("owner.") && alpha.owner_email.ends_with("@admin-read.test")
    );
    assert_eq!(alpha.owner_name, "Owner");
    assert_eq!(alpha.created_at, at_minutes(30));
    assert_eq!(alpha.selected_charts_json, None);
    assert_eq!(
        (
            alpha.server_count,
            alpha.active_license_count,
            alpha.alert_count
        ),
        (2, 2, 3),
        "platform admin read: the counts of a cluster: its servers, the ACTIVE licences of its owner (not paused, cancelled or deleted), its rules"
    );
    let bravo = &clusters[1];
    assert_eq!(bravo.selected_charts_json.as_deref(), Some("[\"cpu\"]"));
    assert_eq!((bravo.server_count, bravo.alert_count), (1, 0));
    let ids = [a, b];
    let incidents = port
        .latest_incidents(&ids)
        .await
        .unwrap_or_else(|e| panic!("platform admin read: latest_incidents failed: {e}"));
    assert_eq!(
        incidents.len(),
        1,
        "only a cluster with an incident has a latest one"
    );
    let latest = &incidents[&b];
    assert_eq!(
        latest.title, "second",
        "the latest incident is the newest by creation"
    );
    assert_eq!((latest.started_at, latest.ended_at), (None, None));
    assert!(
        port.latest_incidents(&[])
            .await
            .expect("incidents")
            .is_empty(),
        "no clusters asked, none answered"
    );
    let inside = port
        .cluster_servers(ServerScope::Clusters(ids.to_vec()))
        .await
        .unwrap_or_else(|e| panic!("platform admin read: cluster_servers failed: {e}"));
    assert_eq!(
        inside.servers.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![b_k, a_m, a_z],
        "platform admin read: the servers of the LISTED clusters by server name (the other cluster's server is not there)"
    );
    assert!(inside.servers.iter().all(|s| s.id != o_x));
    let kilo = &inside.servers[0];
    assert_eq!(
        (
            kilo.cluster_id,
            kilo.name.as_str(),
            kilo.hostname.as_deref(),
            kilo.os.as_deref()
        ),
        (b, "kilo", Some("kilo.test"), Some("linux"))
    );
    assert_eq!(inside.assignments.rows.len(), 1);
    assert_eq!(inside.assignments.rows[0].server_id, a_z);
    assert_eq!(inside.assignments.db_date, Some(fx.today().await));

    // the incident with both marks
    fx.incident(a, "marked", 50, Some(51), Some(52)).await;
    let again = port.latest_incidents(&ids).await.expect("incidents");
    let marked = &again[&a];
    assert_eq!(marked.started_at, Some(at_minutes(51)));
    assert_eq!(marked.ended_at, Some(at_minutes(52)));

    // an owner with nothing, an unknown one, no cluster asked for
    let none = port.list_clusters(Some(UNKNOWN)).await.expect("clusters");
    assert!(none.is_empty());
    let nothing = port
        .cluster_servers(ServerScope::Clusters(Vec::new()))
        .await
        .expect("servers");
    assert!(nothing.servers.is_empty());
    assert_eq!(nothing.assignments.db_date, None);
    // the unfiltered list has them all, in name order, and the whole platform's servers are in scope `All`
    let all = port.list_clusters(None).await.expect("all clusters");
    let all_ids: Vec<Uuid> = all.iter().map(|c| c.id).collect();
    for id in [a, b, o] {
        assert!(
            all_ids.contains(&id),
            "platform admin read: the unfiltered list has cluster {id}"
        );
    }
    assert!(
        all.windows(2).all(|w| w[0].name <= w[1].name),
        "platform admin read: the clusters are ordered by name"
    );
    let every = port
        .cluster_servers(ServerScope::All)
        .await
        .expect("servers");
    assert!(every.servers.iter().any(|s| s.id == o_x));
    assert!(
        every.servers.windows(2).all(|w| w[0].name <= w[1].name),
        "the servers are ordered by name"
    );
}

async fn contract_servers(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let u1 = fx.account(&tag, &AccountSpec::named("Zed", 1)).await; // the address sorts last
    let u2 = fx.account(&tag, &AccountSpec::named("Ann", 2)).await; // and first
    let c_x = fx
        .cluster(u1, &ClusterSpec::named(&format!("cx{tag}"), 1))
        .await; // owner Zed, cluster name second
    let c_y = fx
        .cluster(u2, &ClusterSpec::named(&format!("cy{tag}"), 2))
        .await; // owner Ann, cluster name third
    let c_w = fx
        .cluster(u1, &ClusterSpec::named(&format!("cw{tag}"), 3))
        .await; // owner Zed, cluster name first
    // displayed names: s1 "delta" (name), s2 "alpha" (alias of a server named "zulu"), s3 "charlie", s4 "bravo" (alias of "yankee"), s5 "charlie" too (name tie)
    let mut s1 = ServerSpec::named("delta", 1);
    s1.pinned_ip = Some("10.0.0.1".into());
    s1.paused = true;
    s1.ip_stick = false;
    s1.ingest_mode = "Ignore".into();
    s1.hostname = None;
    s1.os = None;
    let id1 = fx.server(c_x, &s1).await;
    let mut s2 = ServerSpec::named("zulu", 2);
    s2.alias = Some("alpha".into());
    let id2 = fx.server(c_y, &s2).await;
    let id3 = fx.server(c_w, &ServerSpec::named("charlie", 3)).await;
    let mut s4 = ServerSpec::named("yankee", 4);
    s4.alias = Some("bravo".into());
    let id4 = fx.server(c_x, &s4).await;
    let mut s5 = ServerSpec::named("zzz", 5);
    s5.alias = Some("charlie".into());
    let id5 = fx.server(c_y, &s5).await;

    let list = |filter: AdminServerFilter, key: ServerSortKey, direction: SortDirection| {
        let sort = ServerSort { key, direction };
        async move { port.list_servers(filter, sort).await }
    };
    let ids = |l: &crate::platform_admin_read::AdminServerList| -> Vec<Uuid> {
        l.servers
            .iter()
            .map(|s| s.id)
            .filter(|id| [id1, id2, id3, id4, id5].contains(id))
            .collect()
    };
    use ServerSortKey::*;
    use SortDirection::*;
    let none = AdminServerFilter::default();
    // by the displayed name: alpha(2) bravo(4) charlie: tie of the displayed name, the server NAME decides ("charlie" 3 before "zzz" 5), delta(1)
    let l = list(none, Name, Asc).await.expect("servers");
    assert_eq!(
        ids(&l),
        vec![id2, id4, id3, id5, id1],
        "name asc: alias else name, then the server name"
    );
    let l = list(none, Name, Desc).await.expect("servers");
    assert_eq!(
        ids(&l),
        vec![id1, id3, id5, id4, id2],
        "name desc: the primary key flips, the tie of 'charlie' stays ascending by the server name (3 then 5)"
    );
    // by the customer's address: ann (u2: servers 2, 5), zed (u1: servers 1, 3, 4); ties by displayed name, name, id
    let l = list(none, Customer, Asc).await.expect("servers");
    assert_eq!(ids(&l), vec![id2, id5, id4, id3, id1]);
    let l = list(none, Customer, Desc).await.expect("servers");
    assert_eq!(
        ids(&l),
        vec![id4, id3, id1, id2, id5],
        "customer desc: zed first, within an owner the displayed name ascending"
    );
    // by the cluster's name: cw (3), cx (1, 4), cy (2, 5)
    let l = list(none, Cluster, Asc).await.expect("servers");
    assert_eq!(ids(&l), vec![id3, id4, id1, id2, id5]);
    let l = list(none, Cluster, Desc).await.expect("servers");
    assert_eq!(ids(&l), vec![id2, id5, id4, id1, id3]);
    // the row
    let first = l
        .servers
        .iter()
        .find(|s| s.id == id1)
        .unwrap_or_else(|| panic!("server 1 is listed"));
    assert_eq!(first.name, "delta");
    assert_eq!(first.cluster_id, c_x);
    assert_eq!(first.cluster_name, format!("cx{tag}"));
    assert_eq!(first.owner_id, u1);
    assert!(
        first.owner_email.starts_with("zed.") && first.owner_email.ends_with("@admin-read.test")
    );
    assert!(first.platform_paused && !first.ip_stick_mode);
    assert_eq!(first.ingest_mode, "Ignore");
    assert_eq!(first.pinned_ip.as_deref(), Some("10.0.0.1"));
    assert_eq!(
        (
            first.hostname.clone(),
            first.os.clone(),
            first.alias.clone()
        ),
        (None, None, None)
    );
    assert_eq!(first.created_at, at_minutes(1));

    // the filters
    let by_owner = port
        .list_servers(
            AdminServerFilter {
                owner: Some(u1),
                cluster: None,
            },
            ServerSort::default(),
        )
        .await
        .expect("servers");
    assert_eq!(
        by_owner.servers.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![id4, id3, id1],
        "platform admin read: the owner filter admits the servers of the owner's clusters only"
    );
    let by_cluster = port
        .list_servers(
            AdminServerFilter {
                owner: None,
                cluster: Some(c_y),
            },
            ServerSort::default(),
        )
        .await
        .expect("servers");
    assert_eq!(
        by_cluster.servers.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![id2, id5]
    );
    let both = |owner, cluster| {
        let filter = AdminServerFilter {
            owner: Some(owner),
            cluster: Some(cluster),
        };
        async move {
            port.list_servers(filter, ServerSort::default())
                .await
                .expect("servers")
        }
    };
    assert_eq!(
        both(u1, c_x).await.servers.len(),
        2,
        "both filters: both must hold"
    );
    assert!(
        both(u1, c_y).await.servers.is_empty(),
        "platform admin read: an owner filter and a cluster of another owner admit nothing"
    );
    assert!(
        port.list_servers(
            AdminServerFilter {
                owner: Some(UNKNOWN),
                cluster: None
            },
            ServerSort::default()
        )
        .await
        .expect("servers")
        .servers
        .is_empty()
    );
    // the licences are those of the LISTED servers
    let licence = fx
        .licence(u1, &AdminLicenceSpec::in_force("Level720", 1))
        .await;
    fx.assign(id1, licence, -3, None, 1).await;
    let elsewhere = fx
        .licence(u2, &AdminLicenceSpec::in_force("Level360", 2))
        .await;
    fx.assign(id2, elsewhere, -3, None, 2).await;
    let listed = port
        .list_servers(
            AdminServerFilter {
                owner: Some(u1),
                cluster: None,
            },
            ServerSort::default(),
        )
        .await
        .expect("servers");
    assert_eq!(
        listed.assignments.rows.len(),
        1,
        "only the assignments of the listed servers"
    );
    assert_eq!(listed.assignments.rows[0].server_id, id1);
    let held = listed_licences(&listed.assignments);
    assert_eq!(held[&id1].level, "Level720");
    assert_eq!(held[&id1].license_id, licence);
    assert_eq!(held[&id1].days_remaining, 20);
}

async fn contract_assignments(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let owner = fx.account(&tag, &AccountSpec::named("Holder", 1)).await;
    let cluster = fx.cluster(owner, &ClusterSpec::named("holding", 1)).await;
    let server = fx.server(cluster, &ServerSpec::named("held", 1)).await;
    let today = fx.today().await;
    // newest activation first: in force (activated 5 days ago), pending (in 4 days), expired licence (activated 90 ago), deactivated
    let inforce = fx
        .licence(owner, &AdminLicenceSpec::in_force("Level360", 1))
        .await;
    let mut expired = AdminLicenceSpec::in_force("Total", 2);
    expired.start = -200;
    expired.end = -1;
    let expired = fx.licence(owner, &expired).await;
    let mut paused = AdminLicenceSpec::in_force("Level720", 3);
    paused.paused = true;
    let paused = fx.licence(owner, &paused).await;
    fx.assign(server, expired, -90, None, 10).await;
    fx.assign(server, inforce, -5, None, 11).await;
    fx.assign(server, paused, 4, None, 12).await;
    fx.assign(server, inforce, -300, Some(-250), 13).await;

    let rows = port
        .server_assignments(server)
        .await
        .unwrap_or_else(|e| panic!("platform admin read: server_assignments failed: {e}"));
    assert_eq!(
        rows.iter().map(|r| r.activates_at).collect::<Vec<_>>(),
        vec![
            day_after(today, 4),
            day_after(today, -5),
            day_after(today, -90),
            day_after(today, -300)
        ],
        "platform admin read: server_assignments newest activation first"
    );
    assert_eq!(
        rows.iter().map(|r| r.is_pending_today).collect::<Vec<_>>(),
        vec![true, false, false, false],
        "platform admin read: pending is not deactivated and activating after the store's today"
    );
    assert_eq!(rows[0].license_id, paused);
    assert_eq!(rows[0].level, "Level720");
    assert_eq!(rows[0].duration_months, 12);
    assert_eq!(rows[0].server_id, server);
    assert_eq!(rows[1].end_date, day_after(today, 20));
    assert_eq!(rows[3].deactivated_at, Some(day_after(today, -250)));
    assert!(rows[0].deactivated_at.is_none());
    assert!(
        port.server_assignments(UNKNOWN)
            .await
            .expect("assignments")
            .is_empty(),
        "an unknown server has none"
    );
    // a deactivated assignment is never pending, whatever its start
    let late = fx.server(cluster, &ServerSpec::named("later", 2)).await;
    fx.assign(late, inforce, 10, Some(12), 14).await;
    let rows = port.server_assignments(late).await.expect("assignments");
    assert_eq!(rows.len(), 1);
    assert!(
        !rows[0].is_pending_today,
        "platform admin read: a deactivated assignment is not pending"
    );

    // the licence a server HOLDS: the first in force of the newest-first list
    let listed = port
        .list_servers(
            AdminServerFilter {
                owner: Some(owner),
                cluster: Some(cluster),
            },
            ServerSort::default(),
        )
        .await
        .expect("servers");
    let held = listed_licences(&listed.assignments);
    assert_eq!(listed.assignments.db_date, Some(today));
    assert_eq!(
        held[&server].license_id, inforce,
        "the pending and the expired are not the held licence"
    );
    assert_eq!(held[&server].days_remaining, 20);
    assert!(
        !held.contains_key(&late),
        "a deactivated assignment holds nothing"
    );
}

async fn contract_customers(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    // five accounts whose three counts are all different and in different orders; names and addresses in yet another order
    //                      name      created  clusters servers licences
    let plan = [
        ("Echo", 5, 1, 4, 2),
        ("Delta", 4, 4, 1, 4),
        ("Charlie", 3, 3, 3, 1),
        ("Bravo", 2, 2, 2, 3),
        ("Alpha", 1, 0, 0, 0),
    ];
    let mut ids = Vec::new();
    for (name, created, clusters, servers, licences) in plan {
        let id = fx
            .account(&tag, &AccountSpec::named(name, created * 10))
            .await;
        ids.push(id);
        let mut first = None;
        for c in 0..clusters {
            let cluster = fx
                .cluster(id, &ClusterSpec::named(&format!("{name}{c}"), c))
                .await;
            first.get_or_insert(cluster);
        }
        for s in 0..servers {
            fx.server(
                first.expect("a server needs a cluster"),
                &ServerSpec::named(&format!("{name}{s}"), s),
            )
            .await;
        }
        for l in 0..licences {
            fx.licence(id, &AdminLicenceSpec::in_force("Level360", l))
                .await;
        }
    }
    // a deleted licence is not counted, a paused one is
    let (echo, delta, charlie, bravo, alpha) = (ids[0], ids[1], ids[2], ids[3], ids[4]);
    let mut deleted = AdminLicenceSpec::in_force("Level360", 50);
    deleted.deleted = true;
    fx.licence(echo, &deleted).await;
    let mut paused = AdminLicenceSpec::in_force("Level360", 51);
    paused.paused = true;
    fx.licence(delta, &paused).await;
    // a deleted account and a blocked one
    let mut gone = AccountSpec::named("Ghost", 60);
    gone.deleted = true;
    let ghost = fx.account(&tag, &gone).await;
    let mut blocked = AccountSpec::named("Zulu", 70);
    blocked.blocked = true;
    blocked.is_admin = true;
    let zulu = fx.account(&tag, &blocked).await;

    let q = |sort, direction| page(&tag, sort, direction, 50, 0);
    let ask = |query: CustomerPageQuery| async move {
        let total = port
            .count_customers(&query.filter)
            .await
            .unwrap_or_else(|e| panic!("platform admin read: count_customers failed: {e}"));
        let rows = port
            .list_customers(&query)
            .await
            .unwrap_or_else(|e| panic!("platform admin read: list_customers failed: {e}"));
        CustomerView { total, rows }
    };
    let order = |p: &CustomerView| p.rows.iter().map(|r| r.id).collect::<Vec<_>>();
    use CustomerSortField::*;
    use SortDirection::*;
    // the default admits the live accounts: five and the blocked one
    let p = ask(q(CreatedAt, Asc)).await;
    assert_eq!(
        p.total, 6,
        "platform admin read: the total of what the filter admits (a deleted account is not admitted)"
    );
    assert_eq!(
        order(&p),
        vec![alpha, bravo, charlie, delta, echo, zulu],
        "platform admin read: a deleted account is not admitted unless asked for"
    );
    let by = |field, dir| {
        let query = q(field, dir);
        async move { order(&ask(query).await) }
    };
    // (zulu has no cluster, server or licence: the same as alpha's 0 for the counts, so the counts are asserted without it)
    let counts = |sort, direction| {
        let mut query = q(sort, direction);
        query.filter.search = Some(tag.clone());
        async move {
            ask(query)
                .await
                .rows
                .into_iter()
                .filter(|r| r.id != zulu)
                .map(|r| r.id)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        by(Email, Asc).await,
        vec![alpha, bravo, charlie, delta, echo, zulu]
    );
    assert_eq!(
        by(Email, Desc).await,
        vec![zulu, echo, delta, charlie, bravo, alpha]
    );
    assert_eq!(
        by(Name, Desc).await,
        vec![zulu, echo, delta, charlie, bravo, alpha]
    );
    assert_eq!(
        by(CreatedAt, Desc).await,
        vec![zulu, echo, delta, charlie, bravo, alpha]
    );
    assert_eq!(
        counts(ClusterCount, Desc).await,
        vec![delta, charlie, bravo, echo, alpha]
    );
    assert_eq!(
        counts(ServerCount, Desc).await,
        vec![echo, charlie, bravo, delta, alpha]
    );
    assert_eq!(
        counts(LicenseCount, Desc).await,
        vec![delta, bravo, echo, charlie, alpha]
    );
    assert_eq!(
        counts(ClusterCount, Asc).await,
        vec![alpha, echo, bravo, charlie, delta]
    );
    let p = ask(q(CreatedAt, Asc)).await;
    let row = |id| {
        p.rows
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id} is listed"))
    };
    let e = row(echo);
    assert_eq!(
        (e.cluster_count, e.server_count, e.license_count),
        (1, 4, 2),
        "platform admin read: the counts of an account: its clusters, the servers of those, its licences that are not deleted"
    );
    assert_eq!(row(delta).license_count, 5, "a paused licence is counted");
    assert_eq!(row(delta).server_count, 1);
    assert_eq!(e.name, "Echo");
    assert!(e.email.starts_with("echo.") && e.email.ends_with("@admin-read.test"));
    assert_eq!(e.created_at, at_minutes(50));
    assert!(!e.is_admin && e.blocked_at.is_none() && e.deleted_at.is_none());
    assert!(row(zulu).is_admin && row(zulu).blocked_at.is_some());

    // include_deleted admits the deleted one, with its mark
    let mut query = q(CreatedAt, Asc);
    query.filter.include_deleted = true;
    let p = ask(query).await;
    assert_eq!(p.total, 7);
    let g = p
        .rows
        .iter()
        .find(|r| r.id == ghost)
        .expect("the deleted account is admitted on request");
    assert!(g.deleted_at.is_some());

    // paging: the total is the filter's, the page is the window
    let mut query = q(CreatedAt, Asc);
    query.limit = 2;
    query.offset = 2;
    let p = ask(query).await;
    assert_eq!(
        (p.total, order(&p)),
        (6, vec![charlie, delta]),
        "platform admin read: the total is the filter's, the page is the window"
    );
    let mut query = q(CreatedAt, Asc);
    query.limit = 2;
    query.offset = 40;
    let p = ask(query).await;
    assert_eq!(
        (p.total, p.rows.len()),
        (6, 0),
        "a page past the end is empty with the true total"
    );

    // the search is literal text, case-insensitive, in the address or the name
    let mut query = q(CreatedAt, Asc);
    query.filter.search = Some(format!("ECHO.{}", tag.to_ascii_uppercase()));
    assert_eq!(
        order(&ask(query).await),
        vec![echo],
        "case-insensitive, in the address"
    );
    let mut query = q(CreatedAt, Asc);
    query.filter.search = Some("charl".to_string());
    assert!(
        ask(query).await.rows.iter().any(|r| r.id == charlie),
        "in the name"
    );
    for wildcard in ["%", "_", "\\", "a_b", "%%"] {
        let mut query = q(CreatedAt, Asc);
        query.filter.search = Some(format!("{tag}{wildcard}"));
        assert_eq!(
            ask(query).await.total,
            0,
            "platform admin read: `{wildcard}` means itself, not a wildcard"
        );
    }
    // an account whose NAME holds the LIKE characters is found by them, and by nothing else
    let mut odd = AccountSpec::named("Odd", 80);
    odd.name = format!("a_b%c\\d{tag}");
    let odd_id = fx.account(&tag, &odd).await;
    for (needle, found) in [
        ("a_b%c\\d", true),
        ("a%b", false),
        ("a_b_c", false),
        ("axb", false),
    ] {
        let mut query = q(CreatedAt, Asc);
        query.filter.search = Some(needle.to_string());
        let hit = ask(query).await.rows.iter().any(|r| r.id == odd_id);
        assert_eq!(hit, found, "platform admin read: the search `{needle}`");
    }

    // the bounds are on creation, both inclusive
    let mut query = q(CreatedAt, Asc);
    query.filter.from = Some(at_minutes(30));
    query.filter.to = Some(at_minutes(50));
    assert_eq!(
        order(&ask(query).await),
        vec![charlie, delta, echo],
        "from and to are inclusive"
    );
    let mut query = q(CreatedAt, Asc);
    query.filter.from = Some(at_minutes(31));
    query.filter.to = Some(at_minutes(49));
    assert_eq!(order(&ask(query).await), vec![delta]);
    let mut query = q(CreatedAt, Asc);
    query.filter.to = Some(at_minutes(10));
    assert_eq!(order(&ask(query).await), vec![alpha]);
}

async fn contract_customer_licences(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let customer = fx.account(&tag, &AccountSpec::named("Buyer", 1)).await;
    let mut old = AdminLicenceSpec::in_force("Level360", 10);
    old.start = -400;
    old.end = -35; // over
    let old = fx.licence(customer, &old).await;
    let live = fx
        .licence(customer, &AdminLicenceSpec::in_force("Total", 20))
        .await;
    let mut paused = AdminLicenceSpec::in_force("Level720", 30);
    paused.paused = true;
    let paused = fx.licence(customer, &paused).await;
    let mut cancelled = AdminLicenceSpec::in_force("Level360", 40);
    cancelled.cancelled = true;
    let cancelled = fx.licence(customer, &cancelled).await;
    let mut gone = AdminLicenceSpec::in_force("Level360", 50);
    gone.deleted = true;
    let gone = fx.licence(customer, &gone).await;
    let mut future = AdminLicenceSpec::in_force("Free", 60);
    future.start = 3;
    future.end = 30;
    let future = fx.licence(customer, &future).await;
    let today = fx.today().await;

    let rows = port
        .customer_licences(customer)
        .await
        .unwrap_or_else(|e| panic!("platform admin read: customer_licences failed: {e}"));
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![future, cancelled, paused, live, old],
        "platform admin read: the licences of a customer newest first, a deleted one ({gone}) never"
    );
    assert_eq!(
        rows.iter().map(|r| r.is_active_today).collect::<Vec<_>>(),
        vec![false, false, false, true, false],
        "platform admin read: active today = not paused, cancelled or deleted, started and not ended, by the store's today"
    );
    let l = &rows[3];
    assert_eq!(l.customer_id, customer);
    assert_eq!(l.level, "Total");
    assert_eq!(l.start_date, day_after(today, -10));
    assert_eq!(l.end_date, day_after(today, 20));
    assert_eq!(l.duration_months, 12);
    assert_eq!(l.created_by_user_id, customer);
    assert_eq!(l.created_at, at_minutes(20));
    assert!(l.paused_at.is_none() && l.cancelled_at.is_none() && l.deleted_at.is_none());
    assert!(rows[2].paused_at.is_some());
    assert!(rows[1].cancelled_at.is_some());
    assert!(rows[1].cancel_reason.is_some() && rows[1].cancel_comment.is_some());
    assert!(
        port.customer_licences(UNKNOWN)
            .await
            .expect("licences")
            .is_empty(),
        "an unknown customer holds none"
    );
}

async fn contract_geo(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    let tag = fx.tag().await;
    let one = fx.account(&tag, &AccountSpec::named("Geo", 1)).await;
    let two = fx.account(&tag, &AccountSpec::named("Other", 2)).await;
    fx.geo_block(one, "Country", "FR", 20).await;
    fx.geo_block(one, "Continent", "EU", 10).await;
    fx.geo_block(two, "Country", "DE", 30).await;
    let rows = port
        .geo_blocks_of(one)
        .await
        .unwrap_or_else(|e| panic!("platform admin read: geo_blocks_of failed: {e}"));
    assert_eq!(
        rows.iter()
            .map(|b| (b.level.as_str(), b.code.as_str()))
            .collect::<Vec<_>>(),
        vec![("Continent", "EU"), ("Country", "FR")],
        "platform admin read: the blocks of ONE customer, oldest first"
    );
    assert!(rows.iter().all(|b| b.customer_id == one));
    assert_eq!(rows[0].created_at, at_minutes(10));
    assert!(
        port.geo_blocks_of(UNKNOWN)
            .await
            .expect("blocks")
            .is_empty()
    );

    // the platform's blocks are every row of one table: three of ours at the END of the order (a year after the base)
    let before = port.global_geo_blocks().await.expect("global blocks").len();
    fx.global_geo_block("Country", "ZZ", "Ingress", 600_000)
        .await;
    fx.global_geo_block("Continent", "AN", "Registration", 600_001)
        .await;
    fx.global_geo_block("Country", "KP", "Ingress", 599_999)
        .await;
    let all = port
        .global_geo_blocks()
        .await
        .unwrap_or_else(|e| panic!("platform admin read: global_geo_blocks failed: {e}"));
    assert_eq!(all.len() - before, 3);
    assert!(
        all.windows(2).all(|w| w[0].created_at <= w[1].created_at),
        "platform admin read: the platform's blocks oldest first"
    );
    let tail: Vec<_> = all[all.len() - 3..]
        .iter()
        .map(|b| (b.code.clone(), b.level.clone(), b.block_type.clone()))
        .collect();
    assert_eq!(
        tail[0],
        (
            "KP".to_string(),
            "Country".to_string(),
            "Ingress".to_string()
        )
    );
    assert_eq!(tail[2].2, "Registration");
}

async fn contract_online(port: &dyn PlatformAdminRead, fx: &dyn AdminReadFixture) {
    if !fx.has_metrics() {
        // a process with no metrics database counts none
        assert_eq!(
            port.online_servers(120)
                .await
                .unwrap_or_else(|e| panic!("online_servers failed: {e}")),
            0,
            "platform admin read: no metrics database, no online servers"
        );
        return;
    }
    let tag = fx.tag().await;
    let key = |n: &str| format!("{tag}-{n}");
    let base = port.online_servers(120).await.expect("online servers");
    for (server, secs) in [
        ("a", 5),
        ("a", 6),
        ("a", 7),
        ("b", 30),
        ("c", 100),
        ("d", 130),
        ("e", 3600),
    ] {
        assert!(fx.metric_sample(&key(server), secs).await);
    }
    let now = port.online_servers(120).await.expect("online servers");
    assert_eq!(
        now - base,
        3,
        "platform admin read: servers, not samples (a has three samples), within the window (d at 130 s and e are outside)"
    );
    let wide = port.online_servers(7200).await.expect("online servers");
    assert_eq!(wide - base, 5, "the window is the caller's");
}
