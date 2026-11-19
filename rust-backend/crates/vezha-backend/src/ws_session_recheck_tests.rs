//! The periodic re-check of an open session (`session_tick`, `session_watchdog`,
//! `run_ws_with_session_watchdog`; VEZHA-139).
//!
//! An open terminal / VNC / docker-exec tunnel or live-telemetry SSE stream is authorised once,
//! at its upgrade. Every `WS_REAUTH_INTERVAL` the watchdog asks again: first the account status
//! (blocked / deleted, VEZHA-96), then the SAME gate the route used at the upgrade: the Admin gate
//! for the tunnels (`SessionRecheck::RemoteControl`), the membership gate for the SSE stream
//! (`SessionRecheck::ServerAccess`), nothing more for the dashboard socket
//! (`SessionRecheck::Account`). A refusal (403, 404) ends the session, an answer that is not a
//! refusal (the database could not be asked) keeps it.
//!
//! The end-to-end proof, with real sockets and a paused clock, is in the streaming suite
//! (`tunnel_watchdog_*`, `sse_live_telemetry_*`); here the DECISION is pinned as a table, by calling
//! `session_tick` directly, on both storage paths:
//!
//! * the plain tier: no business database (the in-memory `Store`), the table, the answers of the
//!   gate that are not refusals (`gate_verdict`), a failed membership lookup (`LookupFailure`),
//!   and the real watchdog on a paused clock (the interval is 60 s and nothing closes early);
//! * the database tier: the same table on Postgres (membership, roles, grants with and without the
//!   legacy grants table, blocked, deleted, a deleted or moved server), and an outage: a tick
//!   that cannot reach the database keeps the session, the next one that can ends it.

use super::db_fault_harness::FaultyPostgres;
use super::http_harness::TestApp;
use super::pg_test_harness::TestDb;
use super::*;

/// What a tick decides, shorthand for the tables.
const KEEP: SessionVerdict = SessionVerdict::Keep;
const END: SessionVerdict = SessionVerdict::End;

/// Who is asking. Every world seeds one user of each kind; `GrantOnly` and `GrantViewer` exist
/// only where the legacy `cluster_access_grants` table does (the database tier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    /// `clusters.owner_id` of the cluster that owns the server.
    Owner,
    /// A member with the role Admin.
    Admin,
    Manager,
    Viewer,
    /// Not a member of anything.
    Outsider,
    /// A platform admin (`AuthContext::is_admin`), not a member.
    Platform,
    /// The owner of ANOTHER cluster (the one the server moves to in one scenario).
    OtherOwner,
    /// A grant holder with no member row: acts as an Owner.
    GrantOnly,
    /// A Viewer member who also holds a grant: the member row wins, a Viewer.
    GrantViewer,
}

const ALL: [Who; 9] = [
    Who::Owner,
    Who::Admin,
    Who::Manager,
    Who::Viewer,
    Who::Outsider,
    Who::Platform,
    Who::OtherOwner,
    Who::GrantOnly,
    Who::GrantViewer,
];

/// What happens to the world between two ticks.
#[derive(Clone, Copy, Debug)]
enum Change {
    None,
    RemoveMember(Who),
    SetRole(Who, &'static str),
    DeleteServer,
    MoveServerToTheOtherCluster,
    // database tier only
    Block(Who),
    Delete(Who),
    DeleteGrant(Who),
}

/// `(remote control tunnel, live-telemetry stream)` verdicts of one user.
type Verdicts = (SessionVerdict, SessionVerdict);

/// The verdicts of every user before anything changes. `grants_table`: the legacy table exists.
fn baseline(who: Who, grants_table: bool) -> Verdicts {
    match who {
        // Owner, Admin, a platform admin and a grant holder (an Owner-equivalent) pass both gates
        Who::Owner | Who::Admin | Who::Platform => (KEEP, KEEP),
        Who::GrantOnly if grants_table => (KEEP, KEEP),
        // a Manager or a Viewer is a member (the stream needs only that) but not an Admin
        Who::Manager | Who::Viewer | Who::GrantViewer => (END, KEEP),
        Who::Outsider | Who::OtherOwner | Who::GrantOnly => (END, END),
    }
}

struct Scenario {
    name: &'static str,
    change: Change,
    /// What differs from the baseline after the change.
    overrides: &'static [(Who, Verdicts)],
    database_only: bool,
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "nothing changes",
        change: Change::None,
        overrides: &[],
        database_only: false,
    },
    Scenario {
        name: "an Admin is removed from the cluster",
        change: Change::RemoveMember(Who::Admin),
        overrides: &[(Who::Admin, (END, END))],
        database_only: false,
    },
    Scenario {
        name: "an Admin is demoted to Manager",
        change: Change::SetRole(Who::Admin, "Manager"),
        // a demotion ends the tunnel and NOT the stream (membership only)
        overrides: &[(Who::Admin, (END, KEEP))],
        database_only: false,
    },
    Scenario {
        name: "an Admin is demoted to Viewer",
        change: Change::SetRole(Who::Admin, "Viewer"),
        overrides: &[(Who::Admin, (END, KEEP))],
        database_only: false,
    },
    Scenario {
        name: "a Manager is promoted to Admin",
        change: Change::SetRole(Who::Manager, "Admin"),
        overrides: &[(Who::Manager, (KEEP, KEEP))],
        database_only: false,
    },
    Scenario {
        name: "a Viewer is removed from the cluster",
        change: Change::RemoveMember(Who::Viewer),
        overrides: &[(Who::Viewer, (END, END))],
        database_only: false,
    },
    Scenario {
        // 404: nobody keeps a session on a server that is gone, a platform admin included
        name: "the server is deleted",
        change: Change::DeleteServer,
        overrides: &[
            (Who::Owner, (END, END)),
            (Who::Admin, (END, END)),
            (Who::Manager, (END, END)),
            (Who::Viewer, (END, END)),
            (Who::Platform, (END, END)),
            (Who::GrantOnly, (END, END)),
            (Who::GrantViewer, (END, END)),
        ],
        database_only: false,
    },
    Scenario {
        // the gate is asked with the server's CURRENT cluster: after the move only the people of
        // the other cluster (and platform admins, who pass everywhere) keep access
        name: "the server moves to another cluster",
        change: Change::MoveServerToTheOtherCluster,
        overrides: &[
            (Who::Owner, (END, END)),
            (Who::Admin, (END, END)),
            (Who::Manager, (END, END)),
            (Who::Viewer, (END, END)),
            (Who::OtherOwner, (KEEP, KEEP)),
            (Who::GrantOnly, (END, END)),
            (Who::GrantViewer, (END, END)),
        ],
        database_only: false,
    },
    Scenario {
        // decided BEFORE the role: a blocked Admin ends both, a blocked platform admin too
        name: "an Admin is blocked",
        change: Change::Block(Who::Admin),
        overrides: &[(Who::Admin, (END, END))],
        database_only: true,
    },
    Scenario {
        name: "a platform admin is blocked",
        change: Change::Block(Who::Platform),
        overrides: &[(Who::Platform, (END, END))],
        database_only: true,
    },
    Scenario {
        name: "an Owner is deleted",
        change: Change::Delete(Who::Owner),
        overrides: &[(Who::Owner, (END, END))],
        database_only: true,
    },
    Scenario {
        name: "a grant is withdrawn",
        change: Change::DeleteGrant(Who::GrantOnly),
        overrides: &[(Who::GrantOnly, (END, END))],
        database_only: true,
    },
];

fn expected(who: Who, grants_table: bool, scenario: &Scenario) -> Verdicts {
    scenario
        .overrides
        .iter()
        .find(|(w, _)| *w == who)
        .map(|(_, v)| *v)
        .unwrap_or_else(|| baseline(who, grants_table))
}

/// A world the table runs against: a cluster that owns one server, the users of [`Who`].
trait World {
    fn state(&self) -> &Arc<AppState>;
    fn auth(&self, who: Who) -> AuthContext;
    fn server(&self) -> Uuid;
    async fn apply(&self, change: Change);
}

async fn verdicts<W: World>(world: &W, who: Who) -> Verdicts {
    let auth = world.auth(who);
    let (user_id, server_id) = (auth.user_id, world.server());
    let remote = SessionRecheck::RemoteControl {
        server_id,
        auth: auth.clone(),
    };
    let member = SessionRecheck::ServerAccess { server_id, auth };
    (
        session_tick(world.state(), user_id, &remote).await,
        session_tick(world.state(), user_id, &member).await,
    )
}

/// Runs the table on worlds made by `make`. `database`: the scenarios that need rows of
/// `app_users` and the grants run too.
async fn run_table<W: World, F: std::future::Future<Output = W>>(
    make: impl Fn() -> F,
    database: bool,
    grants_table: bool,
) {
    for scenario in SCENARIOS {
        if scenario.database_only && !database {
            continue;
        }
        if matches!(scenario.change, Change::DeleteGrant(_)) && !grants_table {
            continue;
        }
        let world = make().await;
        world.apply(scenario.change).await;
        for who in ALL
            .into_iter()
            .filter(|w| database || !matches!(w, Who::GrantOnly | Who::GrantViewer))
        {
            let want = expected(who, grants_table, scenario);
            // several ticks in a row decide the same: nothing flaps and nothing is consumed
            for tick in 1..=3 {
                assert_eq!(
                    verdicts(&world, who).await,
                    want,
                    "{}: {who:?} at tick {tick} (remote control, live telemetry)",
                    scenario.name
                );
            }
        }
        // the dashboard socket asks for the account status and nothing else
        for who in ALL
            .into_iter()
            .filter(|w| database || !matches!(w, Who::GrantOnly | Who::GrantViewer))
        {
            let account = session_tick(
                world.state(),
                world.auth(who).user_id,
                &SessionRecheck::Account,
            )
            .await;
            let blocked =
                matches!(scenario.change, Change::Block(w) | Change::Delete(w) if w == who);
            assert_eq!(
                account,
                if blocked { END } else { KEEP },
                "{}: the Account recheck of {who:?}",
                scenario.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// plain tier: no business database
// ---------------------------------------------------------------------------

struct MemoryWorld {
    app: TestApp,
    users: HashMap<&'static str, Uuid>,
    cluster: Uuid,
    other_cluster: Uuid,
    server: Uuid,
}

impl MemoryWorld {
    async fn new() -> MemoryWorld {
        let app = TestApp::in_memory().await;
        assert!(app.state.business_db.is_none());
        let names = [
            "owner",
            "admin",
            "manager",
            "viewer",
            "outsider",
            "platform",
            "other_owner",
        ];
        let users: HashMap<&'static str, Uuid> =
            names.iter().map(|n| (*n, Uuid::new_v4())).collect();
        let (cluster, other_cluster, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        {
            let mut store = app.state.store.write().await;
            for (cluster_id, owner) in [(cluster, "owner"), (other_cluster, "other_owner")] {
                store.clusters.insert(
                    cluster_id,
                    Cluster {
                        id: cluster_id,
                        owner_id: users[owner],
                        name: "c".into(),
                        offline_threshold_seconds: 300,
                        metric_window_config_json: None,
                        selected_charts_json: None,
                        enabled_collectors_json: None,
                        created_at: datetime::now(),
                    },
                );
            }
            store.servers.insert(
                server,
                Server {
                    id: server,
                    cluster_id: cluster,
                    name: "s".into(),
                    hostname: None,
                    os: None,
                    pinned_ip: None,
                    platform_paused: false,
                    ingest_mode: "Active".into(),
                    alias: None,
                    ip_stick_mode: false,
                    created_at: datetime::now(),
                    agent_version: None,
                    arch: None,
                    last_ip: None,
                    last_seen_at: None,
                    has_gui: None,
                },
            );
            let mut members = HashMap::new();
            for (name, role) in [
                ("admin", "Admin"),
                ("manager", "Manager"),
                ("viewer", "Viewer"),
            ] {
                members.insert(users[name], role.to_string());
            }
            store.cluster_members.insert(cluster, members);
        }
        MemoryWorld {
            app,
            users,
            cluster,
            other_cluster,
            server,
        }
    }

    fn user(&self, who: Who) -> Uuid {
        let name = match who {
            Who::Owner => "owner",
            Who::Admin => "admin",
            Who::Manager => "manager",
            Who::Viewer => "viewer",
            Who::Outsider => "outsider",
            Who::Platform => "platform",
            Who::OtherOwner => "other_owner",
            Who::GrantOnly | Who::GrantViewer => panic!("no grants without a database"),
        };
        self.users[name]
    }
}

impl World for MemoryWorld {
    fn state(&self) -> &Arc<AppState> {
        &self.app.state
    }

    fn auth(&self, who: Who) -> AuthContext {
        AuthContext {
            user_id: self.user(who),
            is_admin: who == Who::Platform,
        }
    }

    fn server(&self) -> Uuid {
        self.server
    }

    async fn apply(&self, change: Change) {
        let mut store = self.app.state.store.write().await;
        match change {
            Change::None => {}
            Change::RemoveMember(who) => {
                store
                    .cluster_members
                    .get_mut(&self.cluster)
                    .unwrap()
                    .remove(&self.user(who));
            }
            Change::SetRole(who, role) => {
                store
                    .cluster_members
                    .get_mut(&self.cluster)
                    .unwrap()
                    .insert(self.user(who), role.to_string());
            }
            Change::DeleteServer => {
                store.servers.remove(&self.server);
            }
            Change::MoveServerToTheOtherCluster => {
                store.servers.get_mut(&self.server).unwrap().cluster_id = self.other_cluster;
            }
            Change::Block(_) | Change::Delete(_) | Change::DeleteGrant(_) => {
                panic!("{change:?} needs a database")
            }
        }
    }
}

/// Without a business database the same gates decide from the in-memory store (the dev and test
/// builds; not a production mode). The table is the database's, minus what only a database has.
#[tokio::test]
async fn the_recheck_decides_from_the_store_without_a_business_database() {
    run_table(MemoryWorld::new, false, false).await;
}

/// The answers of a gate, as the watchdog sees them: only a REFUSAL (403, 404) ends the session.
/// A failed lookup (500) and an unavailable status (503), or anything else, keeps it; so does an
/// answer of "yes".
#[test]
fn only_a_refusal_of_the_gate_ends_the_session() {
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let answer = |status: StatusCode, code: u64| {
        gate_verdict(
            user,
            server,
            Err(ApiError {
                status,
                code,
                message: String::new(),
            }),
        )
    };
    assert_eq!(gate_verdict(user, server, Ok(Uuid::new_v4())), KEEP);
    // refusals
    assert_eq!(
        answer(StatusCode::FORBIDDEN, 0x000B_0009),
        END,
        "role too low"
    );
    assert_eq!(
        answer(StatusCode::FORBIDDEN, 0x0003_0022),
        END,
        "not a member"
    );
    assert_eq!(
        answer(StatusCode::NOT_FOUND, 0x0003_0024),
        END,
        "server gone (database)"
    );
    assert_eq!(
        answer(StatusCode::NOT_FOUND, 0x0003_0025),
        END,
        "server gone (memory)"
    );
    // failures to ask
    assert_eq!(
        answer(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_MEMBERSHIP_LOOKUP_FAILED
        ),
        KEEP
    );
    assert_eq!(
        answer(StatusCode::INTERNAL_SERVER_ERROR, 0x0009_0001),
        KEEP,
        "pool cannot connect"
    );
    assert_eq!(
        answer(StatusCode::INTERNAL_SERVER_ERROR, 0x0003_0023),
        KEEP,
        "server lookup failed"
    );
    assert_eq!(
        answer(StatusCode::INTERNAL_SERVER_ERROR, 0x00FF_0002),
        KEEP,
        "role lookup failed"
    );
    assert_eq!(
        answer(
            StatusCode::SERVICE_UNAVAILABLE,
            ERR_ACCOUNT_STATUS_UNAVAILABLE
        ),
        KEEP
    );
    assert_eq!(answer(StatusCode::BAD_GATEWAY, 1), KEEP);
    assert!(is_access_refusal(&ApiError::forbidden(1, "x")));
    assert!(!is_access_refusal(&ApiError::internal(1, "x")));
}

/// A membership lookup that FAILS is "no access" for a request (the gates fail closed, as they
/// always did) and an error for the watchdog, which must not end a session over it. Both a pool
/// whose statements fail and a pool that cannot connect.
#[tokio::test]
async fn a_failed_membership_lookup_is_no_access_for_a_request_and_an_error_for_the_watchdog() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "recheck-test").await.unwrap();
    let state = {
        let mut state = (*TestApp::in_memory().await.state).clone();
        state.business_db = Some(pool.clone());
        state
    };
    let auth = AuthContext {
        user_id: Uuid::new_v4(),
        is_admin: false,
    };
    let cluster = Uuid::new_v4();
    for round in ["statements fail", "no connection"] {
        if round == "no connection" {
            fake.cut();
            for _ in 0..500 {
                if pool.client.read().await.is_closed() {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
            assert!(pool.get().await.is_err(), "premise: no connection");
        }
        assert!(
            matches!(
                has_cluster_membership_with(&state, cluster, &auth, LookupFailure::Deny).await,
                Ok(false)
            ),
            "{round}: a request gate fails closed (no access, never an error)"
        );
        let err = has_cluster_membership_with(&state, cluster, &auth, LookupFailure::Surface)
            .await
            .expect_err("the watchdog is told the lookup failed");
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR, "{round}");
        assert!(!is_access_refusal(&err), "{round}: not a refusal");
    }
    assert_eq!(
        ApiError::internal(ERR_MEMBERSHIP_LOOKUP_FAILED, "database error").code,
        0x0003_0026
    );
}

/// A tick whose status lookup cannot be answered keeps the session whatever it is asked
/// afterwards (VEZHA-96, unchanged): the status check answers 503 and the gate is not even asked.
#[tokio::test]
async fn a_tick_that_cannot_read_the_status_keeps_every_kind_of_session() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "recheck-test").await.unwrap();
    let mut state = (*TestApp::in_memory().await.state).clone();
    state.business_db = Some(pool);
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let auth = AuthContext {
        user_id: user,
        is_admin: false,
    };
    for recheck in [
        SessionRecheck::Account,
        SessionRecheck::RemoteControl {
            server_id: server,
            auth: auth.clone(),
        },
        SessionRecheck::ServerAccess {
            server_id: server,
            auth: auth.clone(),
        },
    ] {
        assert_eq!(session_tick(&state, user, &recheck).await, KEEP);
    }
}

/// The real watchdog on a paused clock, without a business database: it ticks every 60 s (the
/// production constant), a revocation is noticed at the NEXT tick and not before, an authorised
/// session is never closed however many ticks pass, and both wrappers (the WebSocket one and the
/// bare future of the SSE stream) behave the same.
#[tokio::test]
async fn the_watchdog_ticks_every_60_seconds_and_ends_only_a_revoked_session() {
    assert_eq!(WS_REAUTH_INTERVAL, StdDuration::from_secs(60));
    let world = MemoryWorld::new().await;
    let remote = |who| SessionRecheck::RemoteControl {
        server_id: world.server,
        auth: world.auth(who),
    };
    let member = |who| SessionRecheck::ServerAccess {
        server_id: world.server,
        auth: world.auth(who),
    };
    // (name, task): two authorised sessions that must survive and four that will be revoked
    let spawn_ws = |recheck: SessionRecheck, who: Who| {
        tokio::spawn(run_ws_with_session_watchdog(
            world.app.state.clone(),
            world.user(who),
            recheck,
            std::future::pending::<()>(),
        ))
    };
    let owner_tunnel = spawn_ws(remote(Who::Owner), Who::Owner);
    let admin_stream = tokio::spawn(session_watchdog(
        world.app.state.clone(),
        world.user(Who::Admin),
        member(Who::Admin),
    ));
    let platform_tunnel = spawn_ws(remote(Who::Platform), Who::Platform);
    let removed_tunnel = spawn_ws(remote(Who::Manager), Who::Manager);
    let demoted_tunnel = spawn_ws(remote(Who::Admin), Who::Admin);
    let removed_stream = tokio::spawn(session_watchdog(
        world.app.state.clone(),
        world.user(Who::Viewer),
        member(Who::Viewer),
    ));
    // a Manager holds a tunnel only in this test (it could not open one): it is the "demoted
    // below Admin" row, ended by the very first tick
    tokio::task::yield_now().await;
    tokio::time::pause();
    let settle = || async {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;

    // no tick yet: nothing is checked per frame or per second, and not at the start either: the
    // Manager's tunnel is already below the gate and must live until the first tick (a watchdog
    // that ticked immediately would end it here: VEZHA-139 tech lead review)
    tokio::time::advance(StdDuration::from_secs(59)).await;
    settle().await;
    for task in [
        &removed_tunnel,
        &owner_tunnel,
        &admin_stream,
        &platform_tunnel,
        &demoted_tunnel,
        &removed_stream,
    ] {
        assert!(!task.is_finished(), "closed before the first tick");
    }
    // the first tick: the Manager's tunnel (rank below Admin) ends, everyone else is fine
    tokio::time::advance(StdDuration::from_secs(2)).await;
    settle().await;
    assert!(
        removed_tunnel.is_finished(),
        "a Manager is below the Admin gate"
    );
    for task in [
        &owner_tunnel,
        &admin_stream,
        &platform_tunnel,
        &demoted_tunnel,
        &removed_stream,
    ] {
        assert!(
            !task.is_finished(),
            "an authorised session was closed by a tick"
        );
    }

    // revocations between two ticks are noticed at the next one, not earlier
    world.apply(Change::SetRole(Who::Admin, "Viewer")).await;
    world.apply(Change::RemoveMember(Who::Viewer)).await;
    tokio::time::advance(StdDuration::from_secs(30)).await;
    settle().await;
    assert!(!demoted_tunnel.is_finished(), "noticed before the tick");
    assert!(!removed_stream.is_finished(), "noticed before the tick");
    tokio::time::advance(StdDuration::from_secs(31)).await;
    settle().await;
    assert!(
        demoted_tunnel.is_finished(),
        "a demoted Admin keeps its tunnel"
    );
    assert!(
        removed_stream.is_finished(),
        "a removed member keeps its stream"
    );
    // a demotion does NOT end a stream: the Admin's stream (membership only) is still there
    assert!(
        !admin_stream.is_finished(),
        "a demotion ended a membership-only stream"
    );

    // twenty more ticks: the Owner, the platform admin and the demoted Admin's stream stay
    for _ in 0..20 {
        tokio::time::advance(StdDuration::from_secs(60)).await;
        settle().await;
    }
    for (name, task) in [
        ("owner tunnel", &owner_tunnel),
        ("platform admin tunnel", &platform_tunnel),
        ("demoted admin's stream", &admin_stream),
    ] {
        assert!(!task.is_finished(), "{name} was closed with no reason");
    }
    // and the server's deletion ends them all, a platform admin included
    world.apply(Change::DeleteServer).await;
    tokio::time::advance(StdDuration::from_secs(60)).await;
    settle().await;
    for (name, task) in [
        ("owner tunnel", &owner_tunnel),
        ("platform admin tunnel", &platform_tunnel),
        ("admin's stream", &admin_stream),
    ] {
        assert!(task.is_finished(), "{name} outlived its server");
    }
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct DatabaseWorld {
    app: TestApp,
    client: tokio_postgres::Client,
    users: HashMap<&'static str, Uuid>,
    cluster: Uuid,
    other_cluster: Uuid,
    server: Uuid,
}

impl DatabaseWorld {
    /// `grants_table`: create the legacy `cluster_access_grants` table (the business schema never
    /// does) and the two grant users' rows; `through`: the business pool connects to this fault
    /// endpoint instead of the database.
    async fn new(grants_table: bool) -> DatabaseWorld {
        let (db, client, users, cluster, other_cluster, server) = Self::seed(grants_table).await;
        let app = TestApp::with_database(db).await;
        assert!(app.state.business_db.is_some());
        DatabaseWorld {
            app,
            client,
            users,
            cluster,
            other_cluster,
            server,
        }
    }

    async fn seed(
        grants_table: bool,
    ) -> (
        TestDb,
        tokio_postgres::Client,
        HashMap<&'static str, Uuid>,
        Uuid,
        Uuid,
        Uuid,
    ) {
        let db = TestDb::create().await.expect("a test database");
        let client = connect_postgres(db.url(), "ws-session-recheck")
            .await
            .expect("connect to the test database");
        let names = [
            "owner",
            "admin",
            "manager",
            "viewer",
            "outsider",
            "platform",
            "other_owner",
            "grant_only",
            "grant_viewer",
        ];
        let users: HashMap<&'static str, Uuid> =
            names.iter().map(|n| (*n, Uuid::new_v4())).collect();
        let (cluster, other_cluster, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for (name, id) in &users {
            client
                .batch_execute(&format!(
                    "INSERT INTO app_users (id, email, password, name, is_admin) \
                     VALUES ('{id}', '{name}@recheck.test', 'x', '{name}', false)"
                ))
                .await
                .unwrap();
        }
        let sql = format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES \
               ('{cluster}', '{owner}', 'c', 300), ('{other_cluster}', '{other_owner}', 'other', 300); \
             INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's'); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{cluster}', '{admin}', 'Admin'), ('{cluster}', '{manager}', 'Manager'), \
               ('{cluster}', '{viewer}', 'Viewer'), ('{cluster}', '{grant_viewer}', 'Viewer')",
            owner = users["owner"],
            other_owner = users["other_owner"],
            admin = users["admin"],
            manager = users["manager"],
            viewer = users["viewer"],
            grant_viewer = users["grant_viewer"],
        );
        client.batch_execute(&sql).await.unwrap();
        if grants_table {
            client
                .batch_execute(&format!(
                    "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
                     INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES \
                       ('{cluster}', '{}'), ('{cluster}', '{}')",
                    users["grant_only"], users["grant_viewer"]
                ))
                .await
                .unwrap();
        }
        (db, client, users, cluster, other_cluster, server)
    }

    fn user(&self, who: Who) -> Uuid {
        self.users[match who {
            Who::Owner => "owner",
            Who::Admin => "admin",
            Who::Manager => "manager",
            Who::Viewer => "viewer",
            Who::Outsider => "outsider",
            Who::Platform => "platform",
            Who::OtherOwner => "other_owner",
            Who::GrantOnly => "grant_only",
            Who::GrantViewer => "grant_viewer",
        }]
    }

    async fn sql(&self, statement: &str) {
        self.client
            .batch_execute(statement)
            .await
            .unwrap_or_else(|err| panic!("`{statement}` failed: {err}"));
    }
}

impl World for DatabaseWorld {
    fn state(&self) -> &Arc<AppState> {
        &self.app.state
    }

    fn auth(&self, who: Who) -> AuthContext {
        AuthContext {
            user_id: self.user(who),
            is_admin: who == Who::Platform,
        }
    }

    fn server(&self) -> Uuid {
        self.server
    }

    async fn apply(&self, change: Change) {
        let (cluster, server) = (self.cluster, self.server);
        match change {
            Change::None => {}
            Change::RemoveMember(who) => {
                self.sql(&format!(
                    "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{}'",
                    self.user(who)
                ))
                .await
            }
            Change::SetRole(who, role) => {
                self.sql(&format!(
                    "UPDATE cluster_members SET role = '{role}' WHERE cluster_id = '{cluster}' AND user_id = '{}'",
                    self.user(who)
                ))
                .await
            }
            Change::DeleteServer => {
                self.sql(&format!("DELETE FROM servers WHERE id = '{server}'")).await
            }
            Change::MoveServerToTheOtherCluster => {
                self.sql(&format!(
                    "UPDATE servers SET cluster_id = '{}' WHERE id = '{server}'",
                    self.other_cluster
                ))
                .await
            }
            Change::Block(who) => {
                self.sql(&format!(
                    "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
                    self.user(who)
                ))
                .await
            }
            Change::Delete(who) => {
                self.sql(&format!(
                    "UPDATE app_users SET deleted_at = NOW() WHERE id = '{}'",
                    self.user(who)
                ))
                .await
            }
            Change::DeleteGrant(who) => {
                self.sql(&format!(
                    "DELETE FROM cluster_access_grants WHERE user_id = '{}'",
                    self.user(who)
                ))
                .await
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_recheck_decides_every_case_of_the_table_with_the_grants_table() {
    run_table(|| DatabaseWorld::new(true), true, true).await;
}

/// An older deployment has no `cluster_access_grants` table: the membership lookup falls back to
/// the member rows alone, exactly as the gates do at the upgrade, and nothing fails.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_recheck_decides_every_case_of_the_table_without_the_grants_table() {
    run_table(|| DatabaseWorld::new(false), true, false).await;
}

/// A gate that cannot be ASKED is not a gate that says no. The status lookup passes (`app_users`
/// is fine) and one table of the gate is unreadable, which is what a failing statement in the
/// middle of a tick looks like: the verdict is KEEP for both kinds of session, and the next tick,
/// with the table back, decides again. The Owner row (membership by `clusters`) and the Admin row
/// (membership by `cluster_members`) are the ones a gate that folded the failure into "no access"
/// (the request gates' fail-closed `LookupFailure::Deny`) would END.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_gate_whose_lookup_fails_keeps_the_session_and_the_next_tick_decides() {
    let world = DatabaseWorld::new(false).await;
    for table in ["cluster_members", "clusters", "servers"] {
        world
            .sql(&format!("ALTER TABLE {table} RENAME TO {table}_broken"))
            .await;
        for who in [Who::Admin, Who::Owner, Who::Viewer] {
            let got = verdicts(&world, who).await;
            assert_eq!(got, (KEEP, KEEP), "{table} unreadable, {who:?}");
        }
        world
            .sql(&format!("ALTER TABLE {table}_broken RENAME TO {table}"))
            .await;
    }
    // the tables are back: the tick decides again, from the rows
    world.apply(Change::RemoveMember(Who::Admin)).await;
    assert_eq!(verdicts(&world, Who::Admin).await, (END, END));
    assert_eq!(verdicts(&world, Who::Owner).await, (KEEP, KEEP));
}

/// The outage: a tick that cannot reach the database keeps the session (VEZHA-96, unchanged, with
/// the gate behind the status check), and the next tick that can ends the session of a user who
/// lost the access meanwhile. `Tunnel` is the WebSocket wrapper, `Stream` the bare future the SSE
/// stream is cut by.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Tunnel,
    Stream,
}

async fn outage_then_revocation(kind: Kind) {
    let (db, client, users, cluster, _other, server) = DatabaseWorld::seed(false).await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let (user, auth) = (
        users["admin"],
        AuthContext {
            user_id: users["admin"],
            is_admin: false,
        },
    );
    let task = match kind {
        Kind::Tunnel => tokio::spawn(run_ws_with_session_watchdog(
            app.state.clone(),
            user,
            SessionRecheck::RemoteControl {
                server_id: server,
                auth,
            },
            std::future::pending::<()>(),
        )),
        Kind::Stream => tokio::spawn(session_watchdog(
            app.state.clone(),
            user,
            SessionRecheck::ServerAccess {
                server_id: server,
                auth,
            },
        )),
    };
    // let the watchdog create its interval before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // the user is removed from the cluster WHILE the database cannot be reached
    endpoint.cut();
    wait_until_closed(&app.state.business_db.clone().unwrap()).await;
    client
        .batch_execute(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{user}'"
        ))
        .await
        .unwrap();
    let attempts = endpoint.accepted();
    let_the_watchdog_run().await;
    wait_until(
        || endpoint.accepted() > attempts,
        "the tick to try the database",
    )
    .await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !task.is_finished(),
        "{kind:?}: an outage at a tick must not end the session"
    );
    let_the_watchdog_run().await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !task.is_finished(),
        "{kind:?}: the outage lasts, so does the session (no bound: VEZHA-214)"
    );

    // the database is back: the next tick sees the removal
    endpoint.restore();
    let_the_watchdog_run().await;
    wait_until(
        || task.is_finished(),
        "the removed member's session to end after the outage",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_outage_keeps_a_removed_admins_tunnel_until_a_tick_can_ask_again() {
    outage_then_revocation(Kind::Tunnel).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_outage_keeps_a_removed_members_stream_until_a_tick_can_ask_again() {
    outage_then_revocation(Kind::Stream).await;
}

/// Moves the clock past the 60 s re-authentication interval without waiting (the watchdog's
/// database access is real I/O: the clock is paused for the jump only).
async fn let_the_watchdog_run() {
    tokio::time::pause();
    tokio::time::advance(StdDuration::from_secs(61)).await;
    tokio::time::resume();
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn wait_until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.client.read().await.is_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection did not close");
}
