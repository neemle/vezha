//! The platform-admin read double: the rules of the port over plain collections. The fixture methods of the contract suite write rows
//! (the real tables have foreign keys, the double keeps none: the suite makes the parents first), the clock plays the store's clock
//! (the day of "today", the window of the online count), and `fail_with` scripts a failing store.
//!
//! The double also plays the [`AdminReadFixture`] of the contract suite for itself.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use uuid::Uuid;
use vezha_domain::datetime::{self, Day, Timestamp};

use super::clock::ManualClock;
use super::contract_platform_admin_read::{
    AccountSpec, AdminLicenceSpec, AdminReadFixture, ClusterSpec, ServerSpec as ServerRowSpec,
    at_minutes, day_after, day_of,
};
use crate::clock::Clock;
use crate::platform_admin_read::{
    AdminAccount, AdminCluster, AdminClusterServer, AdminGeoBlock, AdminGlobalGeoBlock,
    AdminServer, AdminServerFilter, AdminServerList, ClusterServers, CustomerFilter,
    CustomerLicence, CustomerPageQuery, CustomerRow, CustomerSortField, EntityCounts,
    LatestIncident, ListedAssignment, ListedAssignments, LiveAccount, PlatformAdminRead,
    PlatformTotals, ServerAssignment, ServerScope, ServerSort, ServerSortKey, SortDirection,
};
use crate::repo::RepoError;

struct Account {
    id: Uuid,
    spec: AccountSpec,
    email: String,
}

struct Cluster {
    id: Uuid,
    owner: Uuid,
    spec: ClusterSpec,
    seq: usize,
}

struct Server {
    id: Uuid,
    cluster: Uuid,
    spec: ServerRowSpec,
}

struct Licence {
    id: Uuid,
    customer: Uuid,
    spec: AdminLicenceSpec,
    seq: usize,
}

struct Assignment {
    id: Uuid,
    server: Uuid,
    licence: Uuid,
    activates: i64,
    deactivated: Option<i64>,
    created_minutes: i64,
}

struct Incident {
    cluster: Uuid,
    title: String,
    created_minutes: i64,
    started: Option<i64>,
    ended: Option<i64>,
}

#[derive(Default)]
struct State {
    accounts: Vec<Account>,
    clusters: Vec<Cluster>,
    servers: Vec<Server>,
    licences: Vec<Licence>,
    assignments: Vec<Assignment>,
    incidents: Vec<Incident>,
    rules: Vec<Uuid>,
    geo: Vec<(Uuid, Uuid, String, String, i64)>,
    global_geo: Vec<(Uuid, String, String, String, i64)>,
    /// `(server key, instant)`
    samples: Vec<(String, Timestamp)>,
    failing: Option<RepoError>,
}

/// The in-memory platform-admin read port.
pub struct InMemoryPlatformAdminRead {
    clock: Arc<ManualClock>,
    metrics: bool,
    issued: AtomicUsize,
    ids: AtomicUsize,
    state: Mutex<State>,
}

impl InMemoryPlatformAdminRead {
    /// An empty platform with a metrics database, reading time from `clock`.
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self::build(clock, true)
    }

    /// An empty platform of a process that has no metrics database.
    pub fn without_metrics(clock: Arc<ManualClock>) -> Self {
        Self::build(clock, false)
    }

    fn build(clock: Arc<ManualClock>, metrics: bool) -> Self {
        InMemoryPlatformAdminRead {
            clock,
            metrics,
            issued: AtomicUsize::new(0),
            ids: AtomicUsize::new(0),
            state: Mutex::new(State::default()),
        }
    }

    /// Scripts the store: every call fails with `error` until `None` is given. Nothing changes while it fails.
    pub fn fail_with(&self, error: Option<RepoError>) {
        self.lock().failing = error;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read(&self) -> Result<MutexGuard<'_, State>, RepoError> {
        let state = self.lock();
        match &state.failing {
            Some(error) => Err(error.clone()),
            None => Ok(state),
        }
    }

    fn today_of(&self) -> Day {
        day_of(self.clock.now())
    }

    /// A new id (this crate has no random source: the ids count up from 65536; the contract's `UNKNOWN` is far above any of them).
    fn next_id(&self) -> Uuid {
        Uuid::from_u128(0x1_0000 + self.ids.fetch_add(1, Ordering::Relaxed) as u128)
    }

    fn email_of(spec: &AccountSpec, tag: &str) -> String {
        format!("{}.{tag}@admin-read.test", spec.local)
    }

    fn account_row(account: &Account) -> AdminAccount {
        AdminAccount {
            id: account.id,
            email: account.email.clone(),
            name: account.spec.name.clone(),
            is_admin: account.spec.is_admin,
            created_at: at_minutes(account.spec.created_minutes),
            license_level: account.spec.level.clone(),
            license_expires_at: account.spec.expires.then(|| at_minutes(2_000_000)),
            platform_paused: account.spec.paused,
            ip_mismatch_policy: account.spec.policy.clone(),
            blocked_at: account.spec.blocked.then(|| at_minutes(1_000_000)),
        }
    }

    /// The accounts a customers filter admits, in the order of the store.
    fn admitted<'a>(state: &'a State, filter: &CustomerFilter) -> Vec<&'a Account> {
        let needle = filter.search.as_ref().map(|s| s.to_lowercase());
        state
            .accounts
            .iter()
            .filter(|a| filter.include_deleted || !a.spec.deleted)
            .filter(|a| {
                needle.as_ref().is_none_or(|n| {
                    a.email.to_lowercase().contains(n) || a.spec.name.to_lowercase().contains(n)
                })
            })
            .filter(|a| {
                filter
                    .from
                    .is_none_or(|f| at_minutes(a.spec.created_minutes) >= f)
            })
            .filter(|a| {
                filter
                    .to
                    .is_none_or(|t| at_minutes(a.spec.created_minutes) <= t)
            })
            .collect()
    }

    fn day(&self, offset: i64) -> Day {
        day_after(self.today_of(), offset)
    }

    /// The assignments of `servers`, per server newest activation first (then the creation instant, then the id), with the store's today.
    fn assignments_of(&self, state: &State, servers: &[Uuid]) -> ListedAssignments {
        let mut rows: Vec<(&Assignment, &Licence)> = state
            .assignments
            .iter()
            .filter(|a| servers.contains(&a.server))
            .filter_map(|a| {
                state
                    .licences
                    .iter()
                    .find(|l| l.id == a.licence)
                    .map(|l| (a, l))
            })
            .collect();
        rows.sort_by(|(a, _), (b, _)| {
            a.server
                .cmp(&b.server)
                .then(b.activates.cmp(&a.activates))
                .then(b.created_minutes.cmp(&a.created_minutes))
                .then(a.id.cmp(&b.id))
        });
        ListedAssignments {
            db_date: (!rows.is_empty()).then(|| self.today_of()),
            rows: rows
                .into_iter()
                .map(|(a, l)| ListedAssignment {
                    server_id: a.server,
                    license_id: l.id,
                    level: l.spec.level.clone(),
                    start_date: self.day(l.spec.start),
                    end_date: self.day(l.spec.end),
                    is_active: !l.spec.cancelled,
                    paused: l.spec.paused,
                    deleted: l.spec.deleted,
                    activates_at: self.day(a.activates),
                    deactivated: a.deactivated.is_some(),
                })
                .collect(),
        }
    }
}

fn sort_cmp<T: Ord>(a: &T, b: &T, direction: SortDirection) -> std::cmp::Ordering {
    match direction {
        SortDirection::Asc => a.cmp(b),
        SortDirection::Desc => b.cmp(a),
    }
}

fn displayed(server: &Server) -> &str {
    server.spec.alias.as_deref().unwrap_or(&server.spec.name)
}

#[async_trait]
impl PlatformAdminRead for InMemoryPlatformAdminRead {
    async fn ping(&self) -> Result<(), RepoError> {
        self.read().map(|_| ())
    }

    async fn platform_totals(&self) -> Result<PlatformTotals, RepoError> {
        let state = self.read()?;
        Ok(PlatformTotals {
            servers: state.servers.len() as i64,
            clusters: state.clusters.len() as i64,
            users: state.accounts.len() as i64,
        })
    }

    async fn entity_counts(&self) -> Result<EntityCounts, RepoError> {
        let state = self.read()?;
        Ok(EntityCounts {
            users: state.accounts.len() as i64,
            admins: state.accounts.iter().filter(|a| a.spec.is_admin).count() as i64,
            clusters: state.clusters.len() as i64,
            servers: state.servers.len() as i64,
        })
    }

    async fn servers_by_license(&self) -> Result<Vec<(String, i64)>, RepoError> {
        let state = self.read()?;
        let mut by_level: HashMap<String, i64> = HashMap::new();
        for server in &state.servers {
            let level = state
                .clusters
                .iter()
                .find(|c| c.id == server.cluster)
                .and_then(|c| state.accounts.iter().find(|a| a.id == c.owner))
                .map(|a| a.spec.level.clone());
            if let Some(level) = level {
                *by_level.entry(level).or_default() += 1;
            }
        }
        Ok(by_level.into_iter().collect())
    }

    async fn online_servers(&self, within_secs: u32) -> Result<i64, RepoError> {
        let state = self.read()?;
        if !self.metrics {
            return Ok(0);
        }
        let now = self.clock.now();
        let mut seen: Vec<&str> = state
            .samples
            .iter()
            .filter(|(_, at)| datetime::seconds_between(now, *at) < i64::from(within_secs))
            .map(|(key, _)| key.as_str())
            .collect();
        seen.sort_unstable();
        seen.dedup();
        Ok(seen.len() as i64)
    }

    async fn list_accounts(&self) -> Result<Vec<AdminAccount>, RepoError> {
        let state = self.read()?;
        let mut live: Vec<&Account> = state.accounts.iter().filter(|a| !a.spec.deleted).collect();
        live.sort_by_key(|a| a.spec.created_minutes);
        Ok(live.into_iter().map(Self::account_row).collect())
    }

    async fn live_accounts(&self) -> Result<Vec<LiveAccount>, RepoError> {
        let state = self.read()?;
        Ok(state
            .accounts
            .iter()
            .filter(|a| !a.spec.deleted)
            .map(|a| LiveAccount {
                id: a.id,
                email: a.email.clone(),
            })
            .collect())
    }

    async fn list_clusters(&self, owner: Option<Uuid>) -> Result<Vec<AdminCluster>, RepoError> {
        let state = self.read()?;
        let mut clusters: Vec<&Cluster> = state
            .clusters
            .iter()
            .filter(|c| owner.is_none_or(|o| c.owner == o))
            .collect();
        clusters.sort_by(|a, b| a.spec.name.cmp(&b.spec.name).then(a.seq.cmp(&b.seq)));
        let mut rows = Vec::new();
        for cluster in &clusters {
            let Some(account) = state.accounts.iter().find(|a| a.id == cluster.owner) else {
                continue;
            };
            let active = state
                .licences
                .iter()
                .filter(|l| l.customer == cluster.owner)
                .filter(|l| !l.spec.paused && !l.spec.cancelled && !l.spec.deleted)
                .count() as i64;
            rows.push(AdminCluster {
                id: cluster.id,
                owner_id: cluster.owner,
                name: cluster.spec.name.clone(),
                created_at: at_minutes(cluster.spec.created_minutes),
                selected_charts_json: cluster.spec.charts.clone(),
                owner_email: account.email.clone(),
                owner_name: account.spec.name.clone(),
                server_count: state
                    .servers
                    .iter()
                    .filter(|s| s.cluster == cluster.id)
                    .count() as i64,
                active_license_count: active,
                alert_count: state.rules.iter().filter(|r| **r == cluster.id).count() as i64,
            });
        }
        Ok(rows)
    }

    async fn latest_incidents(
        &self,
        clusters: &[Uuid],
    ) -> Result<HashMap<Uuid, LatestIncident>, RepoError> {
        let state = self.read()?;
        let mut latest: HashMap<Uuid, &Incident> = HashMap::new();
        for incident in state
            .incidents
            .iter()
            .filter(|i| clusters.contains(&i.cluster))
        {
            let newer = latest
                .get(&incident.cluster)
                .is_none_or(|held| incident.created_minutes >= held.created_minutes);
            if newer {
                latest.insert(incident.cluster, incident);
            }
        }
        Ok(latest
            .into_iter()
            .map(|(cluster, i)| {
                (
                    cluster,
                    LatestIncident {
                        title: i.title.clone(),
                        started_at: i.started.map(at_minutes),
                        ended_at: i.ended.map(at_minutes),
                    },
                )
            })
            .collect())
    }

    async fn cluster_servers(&self, scope: ServerScope) -> Result<ClusterServers, RepoError> {
        let state = self.read()?;
        let mut servers: Vec<&Server> = state
            .servers
            .iter()
            .filter(|s| match &scope {
                ServerScope::All => true,
                ServerScope::Clusters(ids) => ids.contains(&s.cluster),
            })
            .collect();
        servers.sort_by(|a, b| a.spec.name.cmp(&b.spec.name).then(a.id.cmp(&b.id)));
        let server_ids: Vec<Uuid> = servers.iter().map(|s| s.id).collect();
        Ok(ClusterServers {
            servers: servers
                .into_iter()
                .map(|s| AdminClusterServer {
                    id: s.id,
                    cluster_id: s.cluster,
                    name: s.spec.name.clone(),
                    hostname: s.spec.hostname.clone(),
                    os: s.spec.os.clone(),
                    last_seen_at: s.spec.last_seen_minutes.map(at_minutes),
                })
                .collect(),
            assignments: self.assignments_of(&state, &server_ids),
        })
    }

    async fn list_servers(
        &self,
        filter: AdminServerFilter,
        sort: ServerSort,
    ) -> Result<AdminServerList, RepoError> {
        let state = self.read()?;
        let mut joined: Vec<(&Server, &Cluster, &Account)> = Vec::new();
        for server in &state.servers {
            let Some(cluster) = state.clusters.iter().find(|c| c.id == server.cluster) else {
                continue;
            };
            let Some(owner) = state.accounts.iter().find(|a| a.id == cluster.owner) else {
                continue;
            };
            if filter.owner.is_some_and(|o| owner.id != o)
                || filter.cluster.is_some_and(|c| cluster.id != c)
            {
                continue;
            }
            joined.push((server, cluster, owner));
        }
        joined.sort_by(|(sa, ca, oa), (sb, cb, ob)| {
            let tail = displayed(sa)
                .cmp(displayed(sb))
                .then(sa.spec.name.cmp(&sb.spec.name))
                .then(sa.id.cmp(&sb.id));
            match sort.key {
                ServerSortKey::Name => sort_cmp(&displayed(sa), &displayed(sb), sort.direction)
                    .then(sa.spec.name.cmp(&sb.spec.name))
                    .then(sa.id.cmp(&sb.id)),
                ServerSortKey::Customer => {
                    sort_cmp(&oa.email, &ob.email, sort.direction).then(tail)
                }
                ServerSortKey::Cluster => {
                    sort_cmp(&ca.spec.name, &cb.spec.name, sort.direction).then(tail)
                }
            }
        });
        let ids: Vec<Uuid> = joined.iter().map(|(s, _, _)| s.id).collect();
        Ok(AdminServerList {
            servers: joined
                .into_iter()
                .map(|(s, c, o)| AdminServer {
                    id: s.id,
                    name: s.spec.name.clone(),
                    alias: s.spec.alias.clone(),
                    hostname: s.spec.hostname.clone(),
                    os: s.spec.os.clone(),
                    cluster_id: c.id,
                    cluster_name: c.spec.name.clone(),
                    owner_id: o.id,
                    owner_email: o.email.clone(),
                    platform_paused: s.spec.paused,
                    ip_stick_mode: s.spec.ip_stick,
                    ingest_mode: s.spec.ingest_mode.clone(),
                    pinned_ip: s.spec.pinned_ip.clone(),
                    created_at: at_minutes(s.spec.created_minutes),
                })
                .collect(),
            assignments: self.assignments_of(&state, &ids),
        })
    }

    async fn server_assignments(&self, server: Uuid) -> Result<Vec<ServerAssignment>, RepoError> {
        let state = self.read()?;
        let today = self.today_of();
        let mut rows: Vec<(&Assignment, &Licence)> = state
            .assignments
            .iter()
            .filter(|a| a.server == server)
            .filter_map(|a| {
                state
                    .licences
                    .iter()
                    .find(|l| l.id == a.licence)
                    .map(|l| (a, l))
            })
            .collect();
        rows.sort_by_key(|(a, _)| std::cmp::Reverse(a.activates));
        Ok(rows
            .into_iter()
            .map(|(a, l)| ServerAssignment {
                id: a.id,
                server_id: a.server,
                license_id: l.id,
                activates_at: self.day(a.activates),
                deactivated_at: a.deactivated.map(|d| self.day(d)),
                is_pending_today: a.deactivated.is_none() && self.day(a.activates) > today,
                level: l.spec.level.clone(),
                duration_months: 12,
                end_date: self.day(l.spec.end),
            })
            .collect())
    }

    async fn count_customers(&self, filter: &CustomerFilter) -> Result<i64, RepoError> {
        let state = self.read()?;
        Ok(Self::admitted(&state, filter).len() as i64)
    }

    async fn list_customers(
        &self,
        query: &CustomerPageQuery,
    ) -> Result<Vec<CustomerRow>, RepoError> {
        let state = self.read()?;
        let mut admitted = Self::admitted(&state, &query.filter);
        let counts = |a: &Account| -> (i64, i64, i64) {
            let owned: Vec<Uuid> = state
                .clusters
                .iter()
                .filter(|c| c.owner == a.id)
                .map(|c| c.id)
                .collect();
            let servers = state
                .servers
                .iter()
                .filter(|s| owned.contains(&s.cluster))
                .count() as i64;
            let licences = state
                .licences
                .iter()
                .filter(|l| l.customer == a.id && !l.spec.deleted)
                .count() as i64;
            (owned.len() as i64, servers, licences)
        };
        admitted.sort_by(|a, b| {
            let (ca, cb) = (counts(a), counts(b));
            // the key asked for, then the account's id ascending whatever the direction: a total order, so that accounts that tie on the
            // key (one instant stamped on a bulk import, equal names, equal counts) are on exactly one page (S-RAW-9b, F-5)
            let by_key = match query.sort {
                CustomerSortField::Email => sort_cmp(&a.email, &b.email, query.direction),
                CustomerSortField::Name => sort_cmp(&a.spec.name, &b.spec.name, query.direction),
                CustomerSortField::CreatedAt => sort_cmp(
                    &a.spec.created_minutes,
                    &b.spec.created_minutes,
                    query.direction,
                ),
                CustomerSortField::ClusterCount => sort_cmp(&ca.0, &cb.0, query.direction),
                CustomerSortField::ServerCount => sort_cmp(&ca.1, &cb.1, query.direction),
                CustomerSortField::LicenseCount => sort_cmp(&ca.2, &cb.2, query.direction),
            };
            by_key.then(a.id.cmp(&b.id))
        });
        Ok(admitted
            .into_iter()
            .skip(usize::try_from(query.offset.max(0)).unwrap_or(usize::MAX))
            .take(usize::try_from(query.limit.max(0)).unwrap_or(0))
            .map(|a| {
                let (clusters, servers, licences) = counts(a);
                CustomerRow {
                    id: a.id,
                    email: a.email.clone(),
                    name: a.spec.name.clone(),
                    is_admin: a.spec.is_admin,
                    created_at: at_minutes(a.spec.created_minutes),
                    blocked_at: a.spec.blocked.then(|| at_minutes(1_000_000)),
                    deleted_at: a.spec.deleted.then(|| at_minutes(1_000_001)),
                    cluster_count: clusters,
                    server_count: servers,
                    license_count: licences,
                }
            })
            .collect())
    }

    async fn customer_licences(&self, customer: Uuid) -> Result<Vec<CustomerLicence>, RepoError> {
        let state = self.read()?;
        let mut rows: Vec<&Licence> = state
            .licences
            .iter()
            .filter(|l| l.customer == customer && !l.spec.deleted)
            .collect();
        rows.sort_by(|a, b| {
            b.spec
                .created_minutes
                .cmp(&a.spec.created_minutes)
                .then(b.seq.cmp(&a.seq))
        });
        let today = self.today_of();
        Ok(rows
            .into_iter()
            .map(|l| {
                let start = self.day(l.spec.start);
                let end = self.day(l.spec.end);
                CustomerLicence {
                    id: l.id,
                    customer_id: l.customer,
                    level: l.spec.level.clone(),
                    start_date: start,
                    duration_months: 12,
                    end_date: end,
                    paused_at: l.spec.paused.then(|| at_minutes(1_000_000)),
                    pause_reason: l.spec.paused.then(|| "paused".to_string()),
                    created_by_user_id: l.customer,
                    created_at: at_minutes(l.spec.created_minutes),
                    cancelled_at: l.spec.cancelled.then(|| at_minutes(1_000_000)),
                    cancel_reason: l.spec.cancelled.then(|| "cancelled".to_string()),
                    cancel_comment: l.spec.cancelled.then(|| "comment".to_string()),
                    deleted_at: None,
                    is_active_today: !l.spec.paused
                        && !l.spec.cancelled
                        && !l.spec.deleted
                        && start <= today
                        && end >= today,
                }
            })
            .collect())
    }

    async fn geo_blocks_of(&self, customer: Uuid) -> Result<Vec<AdminGeoBlock>, RepoError> {
        let state = self.read()?;
        let mut rows: Vec<_> = state
            .geo
            .iter()
            .filter(|(_, c, _, _, _)| *c == customer)
            .collect();
        rows.sort_by_key(|(id, _, _, _, minutes)| (*minutes, *id));
        Ok(rows
            .into_iter()
            .map(|(id, customer, level, code, minutes)| AdminGeoBlock {
                id: *id,
                customer_id: *customer,
                level: level.clone(),
                code: code.clone(),
                created_at: at_minutes(*minutes),
            })
            .collect())
    }

    async fn global_geo_blocks(&self) -> Result<Vec<AdminGlobalGeoBlock>, RepoError> {
        let state = self.read()?;
        let mut rows: Vec<_> = state.global_geo.iter().collect();
        rows.sort_by_key(|(id, _, _, _, minutes)| (*minutes, *id));
        Ok(rows
            .into_iter()
            .map(
                |(id, level, code, block_type, minutes)| AdminGlobalGeoBlock {
                    id: *id,
                    level: level.clone(),
                    code: code.clone(),
                    block_type: block_type.clone(),
                    created_at: at_minutes(*minutes),
                },
            )
            .collect())
    }
}

#[async_trait]
impl AdminReadFixture for InMemoryPlatformAdminRead {
    async fn tag(&self) -> String {
        let n = self.issued.fetch_add(1, Ordering::Relaxed);
        format!("t{n}x")
    }

    async fn today(&self) -> Day {
        self.today_of()
    }

    async fn account(&self, tag: &str, spec: &AccountSpec) -> Uuid {
        let id = self.next_id();
        let email = Self::email_of(spec, tag);
        self.lock().accounts.push(Account {
            id,
            spec: spec.clone(),
            email,
        });
        id
    }

    async fn cluster(&self, owner: Uuid, spec: &ClusterSpec) -> Uuid {
        let id = self.next_id();
        let mut state = self.lock();
        let seq = state.clusters.len();
        state.clusters.push(Cluster {
            id,
            owner,
            spec: spec.clone(),
            seq,
        });
        id
    }

    async fn server(&self, cluster: Uuid, spec: &ServerRowSpec) -> Uuid {
        let id = self.next_id();
        self.lock().servers.push(Server {
            id,
            cluster,
            spec: spec.clone(),
        });
        id
    }

    async fn licence(&self, customer: Uuid, spec: &AdminLicenceSpec) -> Uuid {
        let id = self.next_id();
        let mut state = self.lock();
        let seq = state.licences.len();
        state.licences.push(Licence {
            id,
            customer,
            spec: spec.clone(),
            seq,
        });
        id
    }

    async fn assign(
        &self,
        server: Uuid,
        licence: Uuid,
        activates: i64,
        deactivated: Option<i64>,
        created_minutes: i64,
    ) {
        self.lock().assignments.push(Assignment {
            id: self.next_id(),
            server,
            licence,
            activates,
            deactivated,
            created_minutes,
        });
    }

    async fn incident(
        &self,
        cluster: Uuid,
        title: &str,
        created_minutes: i64,
        started_minutes: Option<i64>,
        ended_minutes: Option<i64>,
    ) {
        self.lock().incidents.push(Incident {
            cluster,
            title: title.to_string(),
            created_minutes,
            started: started_minutes,
            ended: ended_minutes,
        });
    }

    async fn alert_rule(&self, cluster: Uuid, _user: Uuid) {
        self.lock().rules.push(cluster);
    }

    async fn geo_block(&self, customer: Uuid, level: &str, code: &str, created_minutes: i64) {
        self.lock().geo.push((
            self.next_id(),
            customer,
            level.to_string(),
            code.to_string(),
            created_minutes,
        ));
    }

    async fn global_geo_block(
        &self,
        level: &str,
        code: &str,
        block_type: &str,
        created_minutes: i64,
    ) {
        self.lock().global_geo.push((
            self.next_id(),
            level.to_string(),
            code.to_string(),
            block_type.to_string(),
            created_minutes,
        ));
    }

    async fn metric_sample(&self, server_key: &str, secs_ago: i64) -> bool {
        if !self.metrics {
            return false;
        }
        let at = datetime::minus_seconds(self.clock.now(), secs_ago);
        self.lock().samples.push((server_key.to_string(), at));
        true
    }

    fn has_metrics(&self) -> bool {
        self.metrics
    }
}
