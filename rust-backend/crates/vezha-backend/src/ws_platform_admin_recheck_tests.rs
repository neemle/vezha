//! The platform-admin flag of an open session (`session_tick`, `current_authority`,
//! `SessionRecheck::PlatformAdmin`; VEZHA-219).
//!
//! A session captured with `AuthContext::is_admin` is held by the platform-admin flag, wholly
//! (the dashboard socket) or in part (a tunnel or a live-telemetry stream of a server of a cluster
//! the user is not in). The tick reads the STORED `app_users.is_admin` with the account status:
//!
//! * the dashboard socket ends as soon as the flag is not true;
//! * a tunnel or a stream is asked its gate AGAIN as a non-admin: a user who is also the Owner or a
//!   member of the cluster keeps what the cluster gives (an Owner passes the Admin gate, a Viewer
//!   does not), anyone else is refused and ends;
//! * a session captured WITHOUT the flag never reads it (a cluster role is not the platform's to
//!   withdraw, and a flag set later gives such a session nothing);
//! * a user the store does not know holds no platform authority;
//! * a tick that cannot get an answer keeps the session (VEZHA-96, VEZHA-218), a demoted platform
//!   admin included, and the first tick that can ask ends it.
//!
//! The end-to-end proof, with real sockets and the demotion route, is in the streaming suite
//! (`a_platform_admin_demoted_through_the_route_*` and its neighbours); here the DECISION is
//! pinned by calling `session_tick` directly on both storage paths (the in-memory `Store`, and
//! Postgres), plus the real watchdog on a paused clock and a database that drops packets.
//!
//! The bound, stated plainly: the stored flag is written by the demotion route
//! (`update_user_role`, at once) and by an authenticated request of THAT user whose token's admin
//! verdict is a decision (`ensure_oidc_user_db`, VEZHA-213: an `Unknown` verdict writes nothing;
//! VEZHA-219 TL: nor does `NoClaim`, a token with no `realm_access.roles` at all).
//! A platform admin whose role is withdrawn only in the identity provider and who makes no further
//! request keeps their sessions until the flag is written.

use super::db_fault_harness::FaultyPostgres;
use super::http_harness::TestApp;
use super::pg_test_harness::TestDb;
use super::*;

const KEEP: SessionVerdict = SessionVerdict::Keep;
const END: SessionVerdict = SessionVerdict::End;

/// The three kinds of session the platform flag can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The dashboard socket (`SessionRecheck::PlatformAdmin`).
    Dashboard,
    /// A terminal, VNC or docker exec tunnel (`SessionRecheck::RemoteControl`).
    Tunnel,
    /// The live-telemetry stream (`SessionRecheck::ServerAccess`).
    Stream,
}

const KINDS: [Kind; 3] = [Kind::Dashboard, Kind::Tunnel, Kind::Stream];

/// `(dashboard, tunnel, stream)`.
type Verdicts = (SessionVerdict, SessionVerdict, SessionVerdict);

/// Who holds the session. Every world seeds one of each; the server belongs to the cluster
/// `OwnerAdmin` owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Person {
    /// A platform admin who is not in the cluster of the server.
    Platform,
    /// The Owner of the cluster of the server, also a platform admin.
    OwnerAdmin,
    /// A Viewer member of the cluster of the server, also a platform admin.
    ViewerAdmin,
    /// A platform admin nobody ever demotes.
    Bystander,
    /// An Admin member of the cluster, not a platform admin.
    MemberAdmin,
    /// A user of no cluster, not a platform admin.
    Outsider,
}

const ALL: [Person; 6] = [
    Person::Platform,
    Person::OwnerAdmin,
    Person::ViewerAdmin,
    Person::Bystander,
    Person::MemberAdmin,
    Person::Outsider,
];

impl Person {
    fn name(self) -> &'static str {
        match self {
            Person::Platform => "platform",
            Person::OwnerAdmin => "owner_admin",
            Person::ViewerAdmin => "viewer_admin",
            Person::Bystander => "bystander",
            Person::MemberAdmin => "member_admin",
            Person::Outsider => "outsider",
        }
    }

    /// Is the user a platform admin when the world is made: the stored flag, and (these tests'
    /// sessions are opened right then) what the session captured at its upgrade.
    fn starts_as_platform_admin(self) -> bool {
        !matches!(self, Person::MemberAdmin | Person::Outsider)
    }
}

/// A world: a cluster that owns one server, the people of [`Person`], and the means to change the
/// stored flag the way the demotion route or a verified request does.
trait World {
    fn state(&self) -> &Arc<AppState>;
    fn user(&self, who: Person) -> Uuid;
    fn server(&self) -> Uuid;
    /// Writes the stored platform-admin flag of `who`.
    async fn set_flag(&self, who: Person, admin: bool);
    /// Removes the stored row of `who`.
    async fn drop_row(&self, who: Person);
}

fn recheck<W: World>(world: &W, who: Person, kind: Kind, captured_admin: bool) -> SessionRecheck {
    let auth = AuthContext {
        user_id: world.user(who),
        is_admin: captured_admin,
    };
    let server_id = world.server();
    match kind {
        Kind::Dashboard => SessionRecheck::PlatformAdmin,
        Kind::Tunnel => SessionRecheck::RemoteControl { server_id, auth },
        Kind::Stream => SessionRecheck::ServerAccess {
            server_id,
            auth,
            full_command_lines: None,
        },
    }
}

/// One tick of each kind of session of `who`, captured with `captured_admin`.
async fn verdicts<W: World>(world: &W, who: Person, captured_admin: bool) -> Verdicts {
    let user = world.user(who);
    let mut answers = Vec::new();
    for kind in KINDS {
        let session = recheck(world, who, kind, captured_admin);
        answers.push(session_tick(world.state(), user, &session).await);
    }
    (answers[0], answers[1], answers[2])
}

/// Several ticks in a row decide the same (nothing flaps, nothing is consumed).
async fn assert_verdicts<W: World>(
    world: &W,
    who: Person,
    captured_admin: bool,
    want: Verdicts,
    when: &str,
) {
    for tick in 1..=3 {
        assert_eq!(
            verdicts(world, who, captured_admin).await,
            want,
            "{who:?} {when}, tick {tick} (dashboard, tunnel, stream)"
        );
    }
}

/// The table. While the flag is true everyone captured as an admin keeps all three kinds of
/// session. Once it is withdrawn from the three who held it (the fourth is the control): the
/// platform admin with no cluster loses all three; the Owner loses the dashboard and keeps the
/// tunnel and the stream (the cluster gives them); the Viewer member loses the dashboard and the
/// tunnel (a Viewer is below the Admin gate) and keeps the stream (membership is enough).
async fn run_flag_table<W: World>(world: W) {
    for who in [
        Person::Platform,
        Person::OwnerAdmin,
        Person::ViewerAdmin,
        Person::Bystander,
    ] {
        assert_verdicts(&world, who, true, (KEEP, KEEP, KEEP), "before any change").await;
    }
    for who in [Person::Platform, Person::OwnerAdmin, Person::ViewerAdmin] {
        world.set_flag(who, false).await;
    }
    assert_verdicts(
        &world,
        Person::Platform,
        true,
        (END, END, END),
        "demoted, no cluster",
    )
    .await;
    assert_verdicts(
        &world,
        Person::OwnerAdmin,
        true,
        (END, KEEP, KEEP),
        "demoted, Owner of the cluster",
    )
    .await;
    assert_verdicts(
        &world,
        Person::ViewerAdmin,
        true,
        (END, END, KEEP),
        "demoted, Viewer of the cluster",
    )
    .await;
    assert_verdicts(
        &world,
        Person::Bystander,
        true,
        (KEEP, KEEP, KEEP),
        "never demoted",
    )
    .await;
}

/// A session captured without the platform flag never reads it: an Admin member keeps what the
/// membership gives whatever the stored flag is, and a user of no cluster whose flag is set AFTER
/// the session was captured gains nothing (the flag cannot give a session what it did not have).
async fn run_uncaptured_flag_is_not_read<W: World>(world: W) {
    for flag in [false, true, false] {
        world.set_flag(Person::MemberAdmin, flag).await;
        let (_, tunnel, stream) = verdicts(&world, Person::MemberAdmin, false).await;
        assert_eq!(
            (tunnel, stream),
            (KEEP, KEEP),
            "an Admin member with the stored flag {flag}"
        );
    }
    for flag in [true, false] {
        world.set_flag(Person::Outsider, flag).await;
        let (_, tunnel, stream) = verdicts(&world, Person::Outsider, false).await;
        assert_eq!(
            (tunnel, stream),
            (END, END),
            "an outsider captured without the flag, stored flag {flag}"
        );
    }
}

/// No stored row, no platform authority: a captured platform admin the world does not know ends.
async fn run_unknown_user_holds_nothing<W: World>(world: W) {
    assert_verdicts(
        &world,
        Person::Platform,
        true,
        (KEEP, KEEP, KEEP),
        "with a row",
    )
    .await;
    world.drop_row(Person::Platform).await;
    assert_verdicts(
        &world,
        Person::Platform,
        true,
        (END, END, END),
        "without a row",
    )
    .await;
}

// ---------------------------------------------------------------------------
// plain tier: no business database
// ---------------------------------------------------------------------------

fn stored_user(id: Uuid, name: &str, is_admin: bool) -> User {
    User {
        id,
        email: format!("{name}@platform-flag.test"),
        password: "x".into(),
        name: name.into(),
        is_admin,
        created_at: datetime::now(),
        license_level: "Total".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: None,
        deleted_at: None,
    }
}

struct MemoryWorld {
    app: TestApp,
    users: HashMap<&'static str, Uuid>,
    server: Uuid,
}

impl MemoryWorld {
    async fn new() -> MemoryWorld {
        let app = TestApp::in_memory().await;
        assert!(app.state.business_db.is_none());
        let users: HashMap<&'static str, Uuid> =
            ALL.iter().map(|p| (p.name(), Uuid::new_v4())).collect();
        let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
        {
            let mut store = app.state.store.write().await;
            for person in ALL {
                let id = users[person.name()];
                store.users.insert(
                    id,
                    stored_user(id, person.name(), person.starts_as_platform_admin()),
                );
            }
            store.clusters.insert(
                cluster,
                Cluster {
                    id: cluster,
                    owner_id: users["owner_admin"],
                    name: "c".into(),
                    offline_threshold_seconds: 300,
                    metric_window_config_json: None,
                    selected_charts_json: None,
                    enabled_collectors_json: None,
                    created_at: datetime::now(),
                },
            );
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
            members.insert(users["viewer_admin"], "Viewer".to_string());
            members.insert(users["member_admin"], "Admin".to_string());
            store.cluster_members.insert(cluster, members);
        }
        MemoryWorld { app, users, server }
    }
}

impl World for MemoryWorld {
    fn state(&self) -> &Arc<AppState> {
        &self.app.state
    }

    fn user(&self, who: Person) -> Uuid {
        self.users[who.name()]
    }

    fn server(&self) -> Uuid {
        self.server
    }

    async fn set_flag(&self, who: Person, admin: bool) {
        let mut store = self.app.state.store.write().await;
        store.users.get_mut(&self.user(who)).unwrap().is_admin = admin;
    }

    async fn drop_row(&self, who: Person) {
        let mut store = self.app.state.store.write().await;
        store.users.remove(&self.user(who));
    }
}

#[tokio::test]
async fn memory_a_withdrawn_platform_flag_ends_the_sessions_it_alone_held_and_keeps_the_ones_the_cluster_holds()
 {
    run_flag_table(MemoryWorld::new().await).await;
}

#[tokio::test]
async fn memory_a_session_captured_without_the_platform_flag_never_reads_it() {
    run_uncaptured_flag_is_not_read(MemoryWorld::new().await).await;
}

#[tokio::test]
async fn memory_a_user_the_store_does_not_know_holds_no_platform_authority() {
    run_unknown_user_holds_nothing(MemoryWorld::new().await).await;
}

/// The real watchdog on a paused clock, without a business database: a demotion is noticed at the
/// NEXT tick and not before, the sessions that only the flag held end together at that tick (the
/// dashboard, the tunnel and the stream of a platform admin of no cluster, and the dashboard of the
/// Owner), the ones the cluster holds (the Owner's tunnel) and a platform admin nobody demoted go on
/// through twenty more ticks.
#[tokio::test]
async fn memory_the_watchdog_ends_a_demoted_platform_admins_sessions_at_the_first_tick_after_the_demotion()
 {
    let world = MemoryWorld::new().await;
    let spawn_ws = |who: Person, kind: Kind| {
        tokio::spawn(run_ws_with_session_watchdog(
            world.app.state.clone(),
            world.user(who),
            recheck(&world, who, kind, true),
            std::future::pending::<()>(),
        ))
    };
    let platform_dashboard = spawn_ws(Person::Platform, Kind::Dashboard);
    let platform_tunnel = spawn_ws(Person::Platform, Kind::Tunnel);
    let platform_stream = tokio::spawn(session_watchdog(
        world.app.state.clone(),
        world.user(Person::Platform),
        recheck(&world, Person::Platform, Kind::Stream, true),
    ));
    let owner_dashboard = spawn_ws(Person::OwnerAdmin, Kind::Dashboard);
    let owner_tunnel = spawn_ws(Person::OwnerAdmin, Kind::Tunnel);
    let bystander_dashboard = spawn_ws(Person::Bystander, Kind::Dashboard);
    let bystander_tunnel = spawn_ws(Person::Bystander, Kind::Tunnel);
    tokio::task::yield_now().await;
    tokio::time::pause();
    let settle = || async {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    let everyone = [
        ("platform dashboard", &platform_dashboard),
        ("platform tunnel", &platform_tunnel),
        ("platform stream", &platform_stream),
        ("owner dashboard", &owner_dashboard),
        ("owner tunnel", &owner_tunnel),
        ("bystander dashboard", &bystander_dashboard),
        ("bystander tunnel", &bystander_tunnel),
    ];

    // the first tick finds everybody authorised
    tokio::time::advance(StdDuration::from_secs(61)).await;
    settle().await;
    for (name, task) in everyone {
        assert!(
            !task.is_finished(),
            "{name} was closed by a tick that found it authorised"
        );
    }

    // the demotions are noticed at the next tick, not before
    world.set_flag(Person::Platform, false).await;
    world.set_flag(Person::OwnerAdmin, false).await;
    tokio::time::advance(StdDuration::from_secs(30)).await;
    settle().await;
    for (name, task) in everyone {
        assert!(!task.is_finished(), "{name}: noticed before the tick");
    }
    tokio::time::advance(StdDuration::from_secs(31)).await;
    settle().await;
    for (name, task) in [
        ("platform dashboard", &platform_dashboard),
        ("platform tunnel", &platform_tunnel),
        ("platform stream", &platform_stream),
        ("owner dashboard", &owner_dashboard),
    ] {
        assert!(task.is_finished(), "{name} outlived the demotion");
    }
    for _ in 0..20 {
        tokio::time::advance(StdDuration::from_secs(60)).await;
        settle().await;
    }
    for (name, task) in [
        ("owner tunnel", &owner_tunnel),
        ("bystander dashboard", &bystander_dashboard),
        ("bystander tunnel", &bystander_tunnel),
    ] {
        assert!(!task.is_finished(), "{name} was closed with no reason");
    }
}

/// A tick that gets no answer keeps the sessions of a platform admin like any other
/// (`SESSION_TICK_TIMEOUT`, VEZHA-218): the status and the stored flag are read in one statement
/// that goes unanswered, and the tick decides what it decides for a 503. The fake database
/// connects and swallows every statement.
#[tokio::test]
async fn a_tick_that_gets_no_answer_keeps_the_sessions_of_a_platform_admin() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let pool = PgPool::new(fake.url(), "platform-flag-tick-bound")
        .await
        .unwrap();
    let mut state = (*TestApp::in_memory().await.state).clone();
    state.business_db = Some(pool);
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let auth = AuthContext {
        user_id: user,
        is_admin: true,
    };
    for session in [
        SessionRecheck::PlatformAdmin,
        SessionRecheck::RemoteControl {
            server_id: server,
            auth: auth.clone(),
        },
        SessionRecheck::ServerAccess {
            server_id: server,
            auth,
            full_command_lines: None,
        },
    ] {
        let verdict = tokio::time::timeout(
            StdDuration::from_secs(10),
            session_tick_within(&state, user, &session, StdDuration::from_millis(300)),
        )
        .await
        .expect("the tick must give up by itself within its bound");
        assert_eq!(verdict, KEEP, "a tick nobody answers keeps the session");
    }
    assert!(
        fake.swallowed() >= 3,
        "every tick's statement reached the silent database: {}",
        fake.swallowed()
    );
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct DatabaseWorld {
    app: TestApp,
    client: tokio_postgres::Client,
    users: HashMap<&'static str, Uuid>,
    server: Uuid,
}

impl DatabaseWorld {
    async fn new() -> DatabaseWorld {
        let (db, client, users, server) = Self::seed().await;
        let app = TestApp::with_database(db).await;
        assert!(app.state.business_db.is_some());
        DatabaseWorld {
            app,
            client,
            users,
            server,
        }
    }

    async fn seed() -> (
        TestDb,
        tokio_postgres::Client,
        HashMap<&'static str, Uuid>,
        Uuid,
    ) {
        let db = TestDb::create().await.expect("a test database");
        let client = connect_postgres(db.url(), "ws-platform-flag")
            .await
            .expect("connect to the test database");
        let users: HashMap<&'static str, Uuid> =
            ALL.iter().map(|p| (p.name(), Uuid::new_v4())).collect();
        let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
        for person in ALL {
            let (name, id) = (person.name(), users[person.name()]);
            let admin = person.starts_as_platform_admin();
            client
                .batch_execute(&format!(
                    "INSERT INTO app_users (id, email, password, name, is_admin) \
                     VALUES ('{id}', '{name}@platform-flag.test', 'x', '{name}', {admin})"
                ))
                .await
                .unwrap();
        }
        client
            .batch_execute(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
                   VALUES ('{cluster}', '{owner}', 'c', 300); \
                 INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's'); \
                 INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
                   VALUES ('{licence}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', '{owner}'); \
                 INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
                   VALUES (gen_random_uuid(), '{server}', '{licence}', '2020-01-01'); \
                 INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
                   ('{cluster}', '{viewer}', 'Viewer'), ('{cluster}', '{member}', 'Admin')",
                // a licence in force: the remote-control sessions need one since VEZHA-146
                licence = Uuid::new_v4(),
                owner = users["owner_admin"],
                viewer = users["viewer_admin"],
                member = users["member_admin"],
            ))
            .await
            .unwrap();
        (db, client, users, server)
    }
}

impl World for DatabaseWorld {
    fn state(&self) -> &Arc<AppState> {
        &self.app.state
    }

    fn user(&self, who: Person) -> Uuid {
        self.users[who.name()]
    }

    fn server(&self) -> Uuid {
        self.server
    }

    async fn set_flag(&self, who: Person, admin: bool) {
        self.client
            .batch_execute(&format!(
                "UPDATE app_users SET is_admin = {admin} WHERE id = '{}'",
                self.user(who)
            ))
            .await
            .unwrap();
    }

    async fn drop_row(&self, who: Person) {
        self.client
            .batch_execute(&format!(
                "DELETE FROM app_users WHERE id = '{}'",
                self.user(who)
            ))
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_withdrawn_platform_flag_ends_the_sessions_it_alone_held_and_keeps_the_ones_the_cluster_holds()
 {
    run_flag_table(DatabaseWorld::new().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_session_captured_without_the_platform_flag_never_reads_it() {
    run_uncaptured_flag_is_not_read(DatabaseWorld::new().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_user_without_a_row_holds_no_platform_authority() {
    run_unknown_user_holds_nothing(DatabaseWorld::new().await).await;
}

/// Moves the clock forward by `by` without waiting (paused for the jump only, the I/O of the
/// watchdog is real).
async fn advance_the_clock(by: StdDuration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// Past the 60 s re-authentication interval.
async fn let_the_watchdog_run() {
    advance_the_clock(StdDuration::from_secs(61)).await;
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

/// The database is unreachable because its packets are DROPPED (VEZHA-218) while a platform admin
/// is demoted: the dashboard socket and the tunnel they hold are kept by every tick that cannot be
/// answered (at its bound, like a 503), and the first tick after the network is back reads the
/// stored flag on a fresh connection and ends both. Production bounds, paused clock.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blackhole_cannot_hold_a_demoted_platform_admins_sessions_past_the_first_tick_that_can_ask()
 {
    let (db, client, users, server) = DatabaseWorld::seed().await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let user = users["platform"];
    let auth = AuthContext {
        user_id: user,
        is_admin: true,
    };
    let dashboard = tokio::spawn(run_ws_with_session_watchdog(
        app.state.clone(),
        user,
        SessionRecheck::PlatformAdmin,
        std::future::pending::<()>(),
    ));
    let tunnel = tokio::spawn(run_ws_with_session_watchdog(
        app.state.clone(),
        user,
        SessionRecheck::RemoteControl {
            server_id: server,
            auth,
        },
        std::future::pending::<()>(),
    ));
    // let the watchdogs create their intervals before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // the platform admin is demoted WHILE the network drops every packet
    endpoint.blackhole();
    client
        .batch_execute(&format!(
            "UPDATE app_users SET is_admin = false WHERE id = '{user}'"
        ))
        .await
        .unwrap();

    // the first tick: its statement goes into the black hole and the tick waits ...
    let_the_watchdog_run().await;
    wait_until(
        || endpoint.swallowed() >= 1,
        "the first tick's statement to be swallowed",
    )
    .await;
    assert!(!dashboard.is_finished() && !tunnel.is_finished());
    // ... until its bound runs out; it keeps the sessions
    advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !dashboard.is_finished() && !tunnel.is_finished(),
        "a tick nobody answers must not end a session"
    );

    // the next tick needs a new connection and the network still drops everything
    let attempts = endpoint.accepted();
    let_the_watchdog_run().await;
    wait_until(
        || endpoint.accepted() > attempts,
        "the next tick to try a new connection",
    )
    .await;
    advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !dashboard.is_finished() && !tunnel.is_finished(),
        "the outage lasts, so do the sessions (administrators' sessions are exempt from the unanswered-tick limit: VEZHA-214)"
    );

    // the network is back: the next tick reads the flag and ends both
    endpoint.restore();
    let_the_watchdog_run().await;
    wait_until(
        || dashboard.is_finished() && tunnel.is_finished(),
        "the demoted platform admin's sessions to end at the first tick that can ask",
    )
    .await;
}

// ---------------------------------------------------------------------------
// QA additions (VEZHA-219)
// ---------------------------------------------------------------------------

/// One watchdog of `kind` for `who`, run as the routes run them (the live-telemetry stream's
/// is the bare `session_watchdog`), captured as a platform admin.
fn spawn_session<W: World>(world: &W, who: Person, kind: Kind) -> tokio::task::JoinHandle<()> {
    let state = world.state().clone();
    let user = world.user(who);
    let session = recheck(world, who, kind, true);
    match kind {
        Kind::Stream => tokio::spawn(session_watchdog(state, user, session)),
        Kind::Dashboard | Kind::Tunnel => tokio::spawn(run_ws_with_session_watchdog(
            state,
            user,
            session,
            std::future::pending::<()>(),
        )),
    }
}

/// A demotion that is undone before a tick is not seen by it: the tick reads the flag, not the
/// history. (The identity provider is the authority of the flag: a user demoted by the route whose
/// token still carries the role is promoted again by their next request.)
async fn run_demotion_undone_between_ticks<W: World>(world: W) {
    for who in [Person::Platform, Person::OwnerAdmin, Person::ViewerAdmin] {
        assert_verdicts(&world, who, true, (KEEP, KEEP, KEEP), "before").await;
        world.set_flag(who, false).await;
        world.set_flag(who, true).await;
        assert_verdicts(
            &world,
            who,
            true,
            (KEEP, KEEP, KEEP),
            "demoted and promoted again between two ticks",
        )
        .await;
    }
}

#[tokio::test]
async fn memory_a_demotion_undone_before_the_tick_ends_nothing() {
    run_demotion_undone_between_ticks(MemoryWorld::new().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_demotion_undone_before_the_tick_ends_nothing() {
    run_demotion_undone_between_ticks(DatabaseWorld::new().await).await;
}

/// `current_authority` can only ever take the platform flag away, never add it, and never
/// changes whose authority it is: the whole truth table.
#[test]
fn current_authority_only_ever_takes_the_platform_flag_away() {
    let user = Uuid::new_v4();
    for (captured, stored, want) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ] {
        let auth = AuthContext {
            user_id: user,
            is_admin: captured,
        };
        let now = current_authority(user, &auth, stored);
        assert_eq!(now.user_id, user, "captured {captured}, stored {stored}");
        assert_eq!(now.is_admin, want, "captured {captured}, stored {stored}");
    }
}

/// How many sessions of each sort the crowd tests open for the demoted user.
const CROWD: usize = 60;

/// Many sessions of ONE demoted platform admin (every kind, many of each) all end at the same
/// tick, with the sessions of the same user that a cluster holds (the Owner's tunnels) and of a
/// platform admin nobody demoted going on through several more ticks. Paused clock.
#[tokio::test]
async fn memory_every_session_of_one_demoted_admin_ends_at_the_same_tick() {
    let world = MemoryWorld::new().await;
    let (mut doomed, mut kept) = (Vec::new(), Vec::new());
    for i in 0..CROWD {
        doomed.push(spawn_session(&world, Person::Platform, KINDS[i % 3]));
        doomed.push(spawn_session(&world, Person::OwnerAdmin, Kind::Dashboard));
        kept.push(spawn_session(&world, Person::OwnerAdmin, Kind::Tunnel));
        kept.push(spawn_session(&world, Person::Bystander, KINDS[i % 3]));
    }
    tokio::task::yield_now().await;
    tokio::time::pause();
    let settle = || async {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    tokio::time::advance(StdDuration::from_secs(61)).await;
    settle().await;
    assert!(
        doomed.iter().chain(kept.iter()).all(|t| !t.is_finished()),
        "a tick that found everyone authorised closed a session"
    );

    world.set_flag(Person::Platform, false).await;
    world.set_flag(Person::OwnerAdmin, false).await;
    tokio::time::advance(StdDuration::from_secs(60)).await;
    settle().await;
    let still_open = doomed.iter().filter(|t| !t.is_finished()).count();
    assert_eq!(
        still_open, 0,
        "sessions of the demoted admins outlived the tick"
    );
    for _ in 0..5 {
        tokio::time::advance(StdDuration::from_secs(60)).await;
        settle().await;
    }
    let closed = kept.iter().filter(|t| t.is_finished()).count();
    assert_eq!(
        closed, 0,
        "sessions the cluster or the flag still holds were closed"
    );
}

/// The same on Postgres, on the single shared connection of the pool: every session of the
/// demoted admin ends within a few real seconds of the first tick that follows the demotion.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_every_session_of_one_demoted_admin_ends_at_the_same_tick() {
    let world = DatabaseWorld::new().await;
    let (mut doomed, mut kept) = (Vec::new(), Vec::new());
    for i in 0..CROWD / 3 {
        doomed.push(spawn_session(&world, Person::Platform, KINDS[i % 3]));
        doomed.push(spawn_session(&world, Person::OwnerAdmin, Kind::Dashboard));
        kept.push(spawn_session(&world, Person::OwnerAdmin, Kind::Tunnel));
        kept.push(spawn_session(&world, Person::Bystander, KINDS[i % 3]));
    }
    // let the watchdogs create their intervals before the clock moves
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let_the_watchdog_run().await;
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    assert!(
        doomed.iter().chain(kept.iter()).all(|t| !t.is_finished()),
        "a tick that found everyone authorised closed a session"
    );

    world.set_flag(Person::Platform, false).await;
    world.set_flag(Person::OwnerAdmin, false).await;
    let_the_watchdog_run().await;
    wait_until(
        || doomed.iter().all(|t| t.is_finished()),
        "every session of the demoted admins to end at one tick",
    )
    .await;
    let_the_watchdog_run().await;
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    assert!(
        kept.iter().all(|t| !t.is_finished()),
        "sessions the cluster or the flag still holds were closed"
    );
}

/// A grant holder (`cluster_access_grants`, an older deployment's table: the tests create it) is
/// a cluster authority too: a platform admin who holds a grant on the cluster of the server keeps
/// the tunnel and the stream when the flag goes (a grant counts as Owner) and loses the dashboard.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_demoted_platform_admin_holding_a_grant_keeps_the_tunnel_and_the_stream() {
    let world = DatabaseWorld::new().await;
    world
        .client
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) \
               SELECT cluster_id, '{user}' FROM servers WHERE id = '{server}'",
            user = world.user(Person::Platform),
            server = world.server,
        ))
        .await
        .unwrap();
    assert_verdicts(
        &world,
        Person::Platform,
        true,
        (KEEP, KEEP, KEEP),
        "with the flag and a grant",
    )
    .await;
    world.set_flag(Person::Platform, false).await;
    assert_verdicts(
        &world,
        Person::Platform,
        true,
        (END, KEEP, KEEP),
        "demoted, holding a grant",
    )
    .await;
}

// ---------------------------------------------------------------------------
// QA additions (VEZHA-214): the exemption from the unanswered-tick limit follows the flag
// ---------------------------------------------------------------------------

/// What the tick tells the count about the platform flag of the session, per kind and per person
/// (QA VEZHA-214): a session captured as a platform admin whose STORED flag is withdrawn reports
/// `Some(true)` even when the cluster keeps it open; one that still holds the flag, `Some(false)`;
/// the dashboard socket never reports (it ends at once instead).
async fn run_the_tick_reports_a_withdrawn_flag<W: World>(world: W) {
    let report = |who: Person, kind: Kind| {
        let user = world.user(who);
        let session = recheck(&world, who, kind, true);
        let state = world.state().clone();
        async move { session_tick_outcome_within(&state, user, &session, SESSION_TICK_TIMEOUT).await }
    };
    for who in [Person::ViewerAdmin, Person::OwnerAdmin, Person::Platform] {
        for kind in [Kind::Tunnel, Kind::Stream] {
            let now = report(who, kind).await;
            assert!(now.answered, "{who:?} {kind:?}");
            assert_eq!(
                now.admin_withdrawn,
                Some(false),
                "{who:?} {kind:?} with the flag"
            );
        }
    }
    assert_eq!(
        report(Person::Platform, Kind::Dashboard)
            .await
            .admin_withdrawn,
        None
    );

    world.set_flag(Person::ViewerAdmin, false).await;
    let viewer = report(Person::ViewerAdmin, Kind::Stream).await;
    assert!(
        viewer.answered && viewer.verdict == KEEP,
        "membership keeps the stream"
    );
    assert_eq!(
        viewer.admin_withdrawn,
        Some(true),
        "...but the flag is gone"
    );
    // a tick the status did not answer says nothing
    assert_eq!(TickOutcome::unanswered().admin_withdrawn, None);

    // promoted again: the count learns that too
    world.set_flag(Person::ViewerAdmin, true).await;
    assert_eq!(
        report(Person::ViewerAdmin, Kind::Stream)
            .await
            .admin_withdrawn,
        Some(false)
    );
}

#[tokio::test]
async fn memory_the_tick_reports_a_withdrawn_flag() {
    run_the_tick_reports_a_withdrawn_flag(MemoryWorld::new().await).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_tick_reports_a_withdrawn_flag() {
    run_the_tick_reports_a_withdrawn_flag(DatabaseWorld::new().await).await;
}

/// The count's side of it: once a tick has seen the flag withdrawn, a stream that held only the
/// flag (a platform admin who is a plain member) is no administrator's for the limit; a stream the
/// cluster's own Admin role gives (full command lines) stays one; a tunnel always is; a
/// re-promotion (or a tick that did not read the flag) restores / keeps what was last learned.
#[test]
fn a_withdrawn_flag_ends_the_exemption_that_only_the_flag_gave() {
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let platform = AuthContext {
        user_id: user,
        is_admin: true,
    };
    let stream = |flag: Option<bool>| SessionRecheck::ServerAccess {
        server_id: server,
        auth: platform.clone(),
        full_command_lines: flag.map(|f| Arc::new(AtomicBool::new(f))),
    };
    let seen = |withdrawn: Option<bool>| TickOutcome {
        verdict: KEEP,
        answered: true,
        admin_withdrawn: withdrawn,
    };
    let mut ticks = UnansweredTicks::default();
    assert!(stream(None).holds_admin_authority(ticks.admin_withdrawn));
    ticks.learn(&seen(Some(true)));
    assert!(
        !stream(None).holds_admin_authority(ticks.admin_withdrawn),
        "only the flag gave it"
    );
    assert!(
        stream(Some(true)).holds_admin_authority(ticks.admin_withdrawn),
        "the cluster's Admin role still gives it"
    );
    assert!(
        SessionRecheck::RemoteControl {
            server_id: server,
            auth: platform.clone()
        }
        .holds_admin_authority(ticks.admin_withdrawn),
        "a tunnel passed the Admin gate at the tick that kept it"
    );
    ticks.learn(&seen(None));
    assert!(
        ticks.admin_withdrawn,
        "a tick that did not read the flag keeps what was learned"
    );
    ticks.learn(&TickOutcome::unanswered());
    assert!(ticks.admin_withdrawn);
    ticks.learn(&seen(Some(false)));
    assert!(
        stream(None).holds_admin_authority(ticks.admin_withdrawn),
        "promoted again"
    );
}

/// The real watchdog on a database that drops packets after a platform admin who is only a Viewer
/// member was demoted (QA VEZHA-214): the demotion is seen by an answered tick (membership keeps
/// the stream), and when the network then drops everything the stream ends at the limit's tick,
/// where an administrator nobody demoted is still open. Before the fix the stream kept the
/// exemption of its upgrade for the whole outage.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_demoted_admins_stream_is_not_exempt_from_the_limit_in_a_later_outage() {
    let (db, client, users, server) = DatabaseWorld::seed().await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let mut state = (*app.state).clone();
    state.session_unanswered_tick_limit = 3;
    let state = Arc::new(state);
    let (viewer, bystander) = (users["viewer_admin"], users["bystander"]);
    let stream_of = |user: Uuid| {
        tokio::spawn(session_watchdog(
            state.clone(),
            user,
            SessionRecheck::ServerAccess {
                server_id: server,
                auth: AuthContext {
                    user_id: user,
                    is_admin: true,
                },
                full_command_lines: None,
            },
        ))
    };
    let demoted = stream_of(viewer);
    let control = stream_of(bystander);
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // demoted: an ANSWERED tick sees it and keeps the stream (a Viewer member may watch)
    client
        .batch_execute(&format!(
            "UPDATE app_users SET is_admin = false WHERE id = '{viewer}'"
        ))
        .await
        .unwrap();
    let_the_watchdog_run().await;
    tokio::time::sleep(StdDuration::from_millis(300)).await;
    assert!(!demoted.is_finished(), "membership keeps the stream");

    // the network drops everything: three ticks in a row go unanswered
    endpoint.blackhole();
    for n in 1..=3 {
        let attempts = endpoint.accepted() + endpoint.swallowed();
        let_the_watchdog_run().await;
        wait_until(
            || endpoint.accepted() + endpoint.swallowed() > attempts,
            "the tick to reach the black hole",
        )
        .await;
        advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        assert_eq!(
            demoted.is_finished(),
            n == 3,
            "tick {n} of 3 unanswered: a demoted admin's stream is an ordinary member's"
        );
        assert!(
            !control.is_finished(),
            "an administrator nobody demoted is exempt"
        );
    }
    control.abort();
}
