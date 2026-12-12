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
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::datetime::{self, Day};
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::LicenceFacts;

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

    /// Sets the three marks of the account of `user` one by one (`deleted_at`, `blocked_at`, `platform_paused`), so that the precedence
    /// of the classification (deleted before blocked before paused) can be asked of accounts that carry more than one (PG2c-3).
    async fn set_marks(&self, user: Uuid, deleted: bool, blocked: bool, paused: bool);

    /// Sets the STORED platform-admin flag of the account of `user` (`app_users.is_admin`), whatever its marks (PG2c-3).
    async fn set_stored_admin(&self, user: Uuid, admin: bool);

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

    /// Sets the platform pause of `server` (`servers.platform_paused`).
    async fn pause_server(&self, server: Uuid, paused: bool);

    /// The date the licence statement judges by: the database's own today (`CURRENT_DATE`), read now.
    async fn today(&self) -> Day;

    /// Makes a licence of `customer` (a user) with the facts of `spec`; returns its id.
    async fn licence(&self, customer: Uuid, spec: &LicenceSpec) -> Uuid;

    /// Rewrites the facts of `licence` (its customer stays).
    async fn change_licence(&self, licence: Uuid, spec: &LicenceSpec);

    /// Assigns `licence` to `server`, active from `activates_at`; returns the assignment's id. Two assignments made one after the
    /// other are made in that order (the second has the later creation instant).
    async fn assign(&self, server: Uuid, licence: Uuid, activates_at: Day) -> Uuid;

    /// Marks the assignment deactivated (as of today).
    async fn deactivate(&self, assignment: Uuid);

    /// Deletes the licence row (the assignments of it go with it).
    async fn remove_licence(&self, licence: Uuid);
}

/// The facts of a licence a fixture writes (`licenses`: the level text as it is stored, the first and last valid day, the active flag,
/// and whether the paused and deleted marks are set).
#[derive(Clone, Debug)]
pub struct LicenceSpec {
    /// `licenses.level`, free text.
    pub level: String,
    /// `licenses.start_date`.
    pub start: Day,
    /// `licenses.end_date`, the last valid day.
    pub end: Day,
    /// `licenses.is_active`.
    pub is_active: bool,
    /// `licenses.paused_at IS NOT NULL`.
    pub paused: bool,
    /// `licenses.deleted_at IS NOT NULL`.
    pub deleted: bool,
}

impl LicenceSpec {
    /// An active, unpaused, undeleted licence of `level` valid from `start` to `end`.
    pub fn new(level: &str, start: Day, end: Day) -> Self {
        Self {
            level: level.to_string(),
            start,
            end,
            is_active: true,
            paused: false,
            deleted: false,
        }
    }
}

fn day(text: &str) -> Day {
    datetime::parse_day(text).unwrap_or_else(|| panic!("{text} is a day"))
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

/// The cluster access port: the owner and its standing, the member rows, the legacy grants (absent and present), the servers (their
/// cluster, their pause, their licences, the licence of their owner) and a crowd.
pub async fn port_contract_cluster_access(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    owners(port, fx).await;
    standings(port, fx).await;
    members(port, fx).await;
    removal(port, fx).await;
    grants(port, fx).await;
    servers(port, fx).await;
    pauses(port, fx).await;
    licences(port, fx).await;
    licence_owners(port, fx).await;
    accounts(port, fx).await;
    crowd(port, fx).await;
}

async fn account_of(port: &dyn ClusterAccess, user: Uuid) -> Option<OwnerStanding> {
    port.account_standing(user)
        .await
        .unwrap_or_else(|e| panic!("cluster access: account_standing failed: {e}"))
}

/// The standing of an account (PG2c-3): the marks classified by the domain's one rule, the STORED platform-admin flag of the same row,
/// a change seen by the next call, nothing for an id that names no account, and a crowd of reads that each get their own account's answer.
async fn accounts(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let (alice, bob) = (fx.user().await, fx.user().await);
    let live = OwnerStanding {
        state: OwnerState::Active,
        is_admin: false,
    };
    assert_eq!(
        account_of(port, alice).await,
        Some(live),
        "cluster access: a new account is live and not a platform admin"
    );
    for state in [
        OwnerState::Deleted,
        OwnerState::Blocked,
        OwnerState::PlatformPaused,
        OwnerState::Active,
    ] {
        fx.set_standing(alice, state).await;
        assert_eq!(
            account_of(port, alice).await,
            Some(OwnerStanding {
                state,
                is_admin: false
            }),
            "cluster access: the account is {state:?} and the next call says so"
        );
        assert_eq!(
            account_of(port, bob).await,
            Some(live),
            "cluster access: the standing is the account's own: another account is not touched"
        );
    }
    // the precedence of the classification: deleted before blocked before paused, whatever the combination of marks
    for (deleted, blocked, paused, state) in [
        (true, true, true, OwnerState::Deleted),
        (true, true, false, OwnerState::Deleted),
        (true, false, true, OwnerState::Deleted),
        (false, true, true, OwnerState::Blocked),
        (false, true, false, OwnerState::Blocked),
        (false, false, true, OwnerState::PlatformPaused),
        (false, false, false, OwnerState::Active),
    ] {
        fx.set_marks(alice, deleted, blocked, paused).await;
        assert_eq!(
            account_of(port, alice).await.map(|a| a.state),
            Some(state),
            "cluster access: deleted {deleted}, blocked {blocked}, paused {paused} reads as {state:?}"
        );
    }
    fx.set_standing(alice, OwnerState::Active).await;
    // the stored platform-admin flag travels with the standing, in every state, and is the account's own
    for state in [
        OwnerState::Active,
        OwnerState::Blocked,
        OwnerState::PlatformPaused,
        OwnerState::Deleted,
    ] {
        fx.set_standing(alice, state).await;
        fx.set_stored_admin(alice, true).await;
        assert_eq!(
            account_of(port, alice).await,
            Some(OwnerStanding {
                state,
                is_admin: true
            }),
            "cluster access: a {state:?} platform admin is read as an admin (the caller decides what the flag is worth)"
        );
        assert_eq!(
            account_of(port, bob).await,
            Some(live),
            "cluster access: the flag is the account's own"
        );
        fx.set_stored_admin(alice, false).await;
        assert_eq!(
            account_of(port, alice).await,
            Some(OwnerStanding {
                state,
                is_admin: false
            }),
            "cluster access: and withdrawn again: nothing is remembered"
        );
    }
    // an id that names no account is no account (`Missing` is the caller's word for it), whatever else the id names
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    for not_an_account in [
        fx.id().await,
        Uuid::nil(),
        cluster,
        fx.server(cluster).await,
    ] {
        assert_eq!(
            account_of(port, not_an_account).await,
            None,
            "cluster access: an id that is no account has no standing"
        );
    }
    // a crowd: every read gets the answer of the account it asked about
    fx.set_standing(bob, OwnerState::Blocked).await;
    fx.set_stored_admin(bob, true).await;
    fx.set_standing(alice, OwnerState::Active).await;
    let ghost = fx.id().await;
    let asks: Vec<Uuid> = (0..30).map(|i| [alice, bob, ghost][i % 3]).collect();
    let answers = join_all(
        asks.iter()
            .map(|&user| port.account_standing(user))
            .collect::<Vec<_>>(),
    )
    .await;
    for (i, (user, answer)) in asks.iter().zip(answers).enumerate() {
        let want = if *user == alice {
            Some(live)
        } else if *user == bob {
            Some(OwnerStanding {
                state: OwnerState::Blocked,
                is_admin: true,
            })
        } else {
            None
        };
        assert_eq!(
            answer.unwrap(),
            want,
            "cluster access: the answer to call {i} in a crowd is its own account's"
        );
    }
}

async fn paused_of(port: &dyn ClusterAccess, server: Uuid) -> Option<bool> {
    port.server_paused(server)
        .await
        .unwrap_or_else(|e| panic!("cluster access: server_paused failed: {e}"))
}

async fn licences_of(port: &dyn ClusterAccess, server: Uuid) -> Option<LicenceFacts> {
    port.server_licences(server)
        .await
        .unwrap_or_else(|e| panic!("cluster access: server_licences failed: {e}"))
}

async fn licence_owned(port: &dyn ClusterAccess, server: Uuid, licence: Uuid) -> Option<bool> {
    port.licence_of_server_owner(server, licence)
        .await
        .unwrap_or_else(|e| panic!("cluster access: licence_of_server_owner failed: {e}"))
}

/// The platform pause of a server (PG2c-2): the flag as it is now, per server, a change seen at once, nothing for an id that is no
/// server.
async fn pauses(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let (a, b) = (fx.server(cluster).await, fx.server(cluster).await);
    for server in [a, b] {
        assert_eq!(
            paused_of(port, server).await,
            Some(false),
            "cluster access: a new server is not paused"
        );
    }
    fx.pause_server(a, true).await;
    assert_eq!(
        paused_of(port, a).await,
        Some(true),
        "cluster access: a paused server is read as paused at once"
    );
    assert_eq!(
        paused_of(port, b).await,
        Some(false),
        "cluster access: the pause is the server's own"
    );
    fx.pause_server(a, false).await;
    assert_eq!(
        paused_of(port, a).await,
        Some(false),
        "cluster access: and unpaused again: nothing is remembered"
    );
    for not_a_server in [fx.id().await, Uuid::nil(), cluster, owner] {
        assert_eq!(
            paused_of(port, not_a_server).await,
            None,
            "cluster access: an id that is no server has no pause (the gate answers it as an unknown server, not as 'not paused')"
        );
    }
    fx.pause_server(b, true).await;
    fx.remove_server(b).await;
    assert_eq!(
        paused_of(port, b).await,
        None,
        "cluster access: a deleted server has no pause"
    );
}

/// The licence assignments of a server (PG2c-2): what the statement of `load_licence_facts` returns, fact for fact, in the order it
/// returns them, judging nothing.
async fn licences(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let owner = fx.user().await;
    let cluster = fx.cluster(owner).await;
    let (a, b) = (fx.server(cluster).await, fx.server(cluster).await);
    assert_eq!(
        licences_of(port, a).await,
        None,
        "cluster access: a server with no assignment holds no licence facts"
    );
    for not_a_server in [fx.id().await, Uuid::nil(), cluster] {
        assert_eq!(
            licences_of(port, not_a_server).await,
            None,
            "cluster access: an id that is no server holds none either"
        );
    }
    let (start, end) = (day("2020-01-01"), day("2099-12-31"));
    let total = fx
        .licence(owner, &LicenceSpec::new("Total", start, end))
        .await;
    let first = fx.assign(a, total, day("2020-02-01")).await;
    let facts = licences_of(port, a)
        .await
        .expect("cluster access: an assigned server has facts");
    assert_eq!(
        facts.judged_on,
        fx.today().await,
        "cluster access: the licence is judged by the DATABASE's today, which travels in the facts"
    );
    assert_eq!(
        facts.assignments,
        vec![Assignment {
            level: "Total".into(),
            start_date: start,
            end_date: end,
            is_active: true,
            paused: false,
            deleted: false,
            activates_at: day("2020-02-01"),
            deactivated: false,
        }],
        "cluster access: the facts of the one assignment, as stored"
    );
    assert_eq!(
        licences_of(port, b).await,
        None,
        "cluster access: the assignments are the server's own"
    );
    // each mark of the licence and of the assignment is its own fact (nothing is judged: a paused licence is still read)
    let marks = [
        (
            LicenceSpec {
                paused: true,
                ..LicenceSpec::new("Total", start, end)
            },
            "paused",
        ),
        (
            LicenceSpec {
                deleted: true,
                ..LicenceSpec::new("Total", start, end)
            },
            "deleted",
        ),
        (
            LicenceSpec {
                is_active: false,
                ..LicenceSpec::new("Total", start, end)
            },
            "cancelled",
        ),
        (
            LicenceSpec::new("Level720", day("2021-03-04"), day("2022-05-06")),
            "level and dates",
        ),
        // the level is TEXT as stored: an unknown level and odd spellings come back unfolded (the domain decides what they mean)
        (LicenceSpec::new("level720 ", start, end), "odd level"),
        (LicenceSpec::new("", start, end), "empty level"),
    ];
    for (spec, what) in marks {
        fx.change_licence(total, &spec).await;
        let read = licences_of(port, a).await.expect("facts");
        assert_eq!(
            read.assignments,
            vec![Assignment {
                level: spec.level.clone(),
                start_date: spec.start,
                end_date: spec.end,
                is_active: spec.is_active,
                paused: spec.paused,
                deleted: spec.deleted,
                activates_at: day("2020-02-01"),
                deactivated: false,
            }],
            "cluster access: a licence that is {what} is read with that fact, at once"
        );
    }
    fx.change_licence(total, &LicenceSpec::new("Total", start, end))
        .await;
    fx.deactivate(first).await;
    let read = licences_of(port, a).await.expect("facts");
    assert!(
        read.assignments.len() == 1 && read.assignments[0].deactivated,
        "cluster access: a deactivated assignment is read as deactivated (and still read)"
    );
    // (QA of PG2c-2: the last licence of a server that is removed leaves the server with NO assignment, that is no facts at all, never
    // empty facts: a double that kept the assignments of a removed licence and left them out of the facts survived every other line)
    let c = fx.server(cluster).await;
    let only = fx
        .licence(owner, &LicenceSpec::new("Level360", start, end))
        .await;
    fx.assign(c, only, day("2020-01-01")).await;
    assert!(
        licences_of(port, c).await.is_some(),
        "cluster access: a server with an assignment holds facts"
    );
    fx.remove_licence(only).await;
    assert_eq!(
        licences_of(port, c).await,
        None,
        "cluster access: when every licence of a server is removed it holds no facts, not empty facts"
    );
    // the order: newest activation first, then the later creation first (the statement's ORDER BY)
    let (l360, l720) = (
        fx.licence(owner, &LicenceSpec::new("Level360", start, end))
            .await,
        fx.licence(owner, &LicenceSpec::new("Level720", start, end))
            .await,
    );
    fx.assign(b, total, day("2020-01-01")).await;
    fx.assign(b, l360, day("2020-03-01")).await;
    fx.assign(b, l720, day("2020-02-01")).await;
    fx.assign(b, l360, day("2020-02-01")).await;
    let levels: Vec<(String, Day)> = licences_of(port, b)
        .await
        .expect("facts")
        .assignments
        .into_iter()
        .map(|a| (a.level, a.activates_at))
        .collect();
    assert_eq!(
        levels,
        vec![
            ("Level360".to_string(), day("2020-03-01")),
            ("Level360".to_string(), day("2020-02-01")),
            ("Level720".to_string(), day("2020-02-01")),
            ("Total".to_string(), day("2020-01-01")),
        ],
        "cluster access: newest activation first; for the same activation the assignment made LATER first"
    );
    // a licence that is removed takes its assignments, and nothing else of the server
    fx.remove_licence(l720).await;
    let levels: Vec<String> = licences_of(port, b)
        .await
        .expect("facts")
        .assignments
        .into_iter()
        .map(|a| a.level)
        .collect();
    assert_eq!(
        levels,
        vec!["Level360", "Level360", "Total"],
        "cluster access: the assignments go with their licence"
    );
    fx.remove_server(a).await;
    assert_eq!(
        licences_of(port, a).await,
        None,
        "cluster access: the assignments go with their server"
    );
}

/// The licence of the owner of a server (PG2c-2): the licence's customer against the CURRENT maker of the server's cluster.
async fn licence_owners(port: &dyn ClusterAccess, fx: &dyn AccessFixture) {
    let (owner, other) = (fx.user().await, fx.user().await);
    let (cluster, elsewhere) = (fx.cluster(owner).await, fx.cluster(other).await);
    let (server, far) = (fx.server(cluster).await, fx.server(elsewhere).await);
    let (start, end) = (day("2020-01-01"), day("2099-12-31"));
    let mine = fx
        .licence(owner, &LicenceSpec::new("Total", start, end))
        .await;
    let theirs = fx
        .licence(other, &LicenceSpec::new("Total", start, end))
        .await;
    assert_eq!(
        licence_owned(port, server, mine).await,
        Some(true),
        "cluster access: the licence of the maker of the server's cluster is the owner's"
    );
    assert_eq!(
        licence_owned(port, server, theirs).await,
        Some(false),
        "cluster access: another customer's licence is not (a licence is read, and it is someone else's)"
    );
    assert_eq!(
        licence_owned(port, far, theirs).await,
        Some(true),
        "cluster access: the comparison is with the cluster of THAT server"
    );
    assert_eq!(
        licence_owned(port, far, mine).await,
        Some(false),
        "cluster access: and the licence of the first maker is not the second's"
    );
    for (server_id, licence_id, what) in [
        (server, fx.id().await, "a licence that is not there"),
        (fx.id().await, mine, "a server that is not there"),
        (server, Uuid::nil(), "the nil licence"),
        (Uuid::nil(), mine, "the nil server"),
        (mine, server, "the ids swapped"),
        (cluster, mine, "the id of a cluster for a server"),
    ] {
        assert_eq!(
            licence_owned(port, server_id, licence_id).await,
            None,
            "cluster access: {what}: nothing to compare, which is not 'not the owner's'"
        );
    }
    // a deleted licence still has its customer (the statement never read the mark: the assignment's own statement refuses it)
    fx.change_licence(
        mine,
        &LicenceSpec {
            deleted: true,
            ..LicenceSpec::new("Total", start, end)
        },
    )
    .await;
    assert_eq!(
        licence_owned(port, server, mine).await,
        Some(true),
        "cluster access: the ownership is the customer's, whatever the marks of the licence say"
    );
    // a cluster that changes hands is seen at once, in both directions
    fx.change_owner(cluster, other).await;
    assert_eq!(
        licence_owned(port, server, mine).await,
        Some(false),
        "cluster access: the cluster changed hands: the old maker's licence is no longer the owner's"
    );
    assert_eq!(
        licence_owned(port, server, theirs).await,
        Some(true),
        "cluster access: and the new maker's is"
    );
    fx.change_owner(cluster, owner).await;
    assert_eq!(licence_owned(port, server, mine).await, Some(true));
    fx.remove_licence(mine).await;
    assert_eq!(
        licence_owned(port, server, mine).await,
        None,
        "cluster access: a licence that is deleted is not there"
    );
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
