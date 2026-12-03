//! The periodic re-check of an open session (`session_tick`, `session_watchdog`,
//! `run_ws_with_session_watchdog`; VEZHA-139).
//!
//! An open terminal / VNC / docker-exec tunnel or live-telemetry SSE stream is authorised once,
//! at its upgrade. Every `WS_REAUTH_INTERVAL` the watchdog asks again: first the account status
//! (blocked / deleted, VEZHA-96), then the SAME gate the route used at the upgrade: the Admin gate
//! for the tunnels (`SessionRecheck::RemoteControl`), the membership gate for the SSE stream
//! (`SessionRecheck::ServerAccess`), nothing more for the dashboard socket
//! (`SessionRecheck::PlatformAdmin`: the stored platform-admin flag, VEZHA-219; the worlds below
//! store their `Platform` user as an admin and the others as not). A refusal (403, 404) ends the
//! session, an answer that is not a refusal (the database could not be asked) keeps it.
//!
//! The end-to-end proof, with real sockets and a paused clock, is in the streaming suite
//! (`tunnel_watchdog_*`, `sse_live_telemetry_*`); here the DECISION is pinned as a table, by calling
//! `session_tick` directly (VEZHA-33 F1 removed the in-memory `Store` path):
//!
//! * the plain tier: the answers of the gate that are not refusals (`gate_verdict`), a failed
//!   membership lookup (an error for every gate) and the interval constant;
//! * the database tier: the same table on Postgres (membership, roles, grants with and without the
//!   legacy grants table, blocked, deleted, a deleted or moved server), and an outage: a tick
//!   that cannot reach the database keeps the session, the next one that can ends it.
//!
//! A database whose packets are DROPPED (VEZHA-218) answers nothing instead of refusing: every
//! tick is bounded (`SESSION_TICK_TIMEOUT`), expiry keeps the session like a 503, and the
//! connection that stalled is replaced, so the first tick after the network is back closes a
//! revoked session. The plain tests use a fake server that connects and never answers
//! (`FaultyPostgres::never_answering_a_query`), the database tests a blackholing proxy in front
//! of the real Postgres (`FaultyPostgres::blackhole`).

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
        // VEZHA-81 (merged after VEZHA-146 wrote this table): a deleted owner hides the cluster
        // from its members, the legacy grant holders and the owner itself, so every session on a
        // server of that cluster ends at the next tick; a platform admin and the people of other
        // clusters are unchanged
        name: "an Owner is deleted",
        change: Change::Delete(Who::Owner),
        overrides: &[
            (Who::Owner, (END, END)),
            (Who::Admin, (END, END)),
            (Who::Manager, (END, END)),
            (Who::Viewer, (END, END)),
            (Who::GrantOnly, (END, END)),
            (Who::GrantViewer, (END, END)),
        ],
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
    /// Makes the stored rows say what `auth` says (VEZHA-215: a tick of a stream that shows full
    /// command lines asks the stored platform-admin flag again). Nothing to do without a database.
    async fn store_the_platform_admin_flag(&self) {}
}

async fn verdicts<W: World>(world: &W, who: Who) -> Verdicts {
    let auth = world.auth(who);
    let (user_id, server_id) = (auth.user_id, world.server());
    let remote = SessionRecheck::RemoteControl {
        server_id,
        auth: auth.clone(),
    };
    let member = SessionRecheck::ServerAccess {
        server_id,
        auth,
        full_command_lines: None,
    };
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
        // the dashboard socket asks for the account status and the stored platform-admin flag
        // (VEZHA-219) and nothing else: only the platform admin of the world holds it, and the
        // table's changes never touch that flag; a block or a deletion ends it
        for who in ALL
            .into_iter()
            .filter(|w| database || !matches!(w, Who::GrantOnly | Who::GrantViewer))
        {
            let account = session_tick(
                world.state(),
                world.auth(who).user_id,
                &SessionRecheck::PlatformAdmin,
            )
            .await;
            let blocked =
                matches!(scenario.change, Change::Block(w) | Change::Delete(w) if w == who);
            assert_eq!(
                account,
                if who == Who::Platform && !blocked {
                    KEEP
                } else {
                    END
                },
                "{}: the PlatformAdmin recheck of {who:?}",
                scenario.name
            );
        }
    }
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
                retry_after: None,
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
        answer(StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001),
        KEEP,
        "pool cannot connect (a 503 since VEZHA-214)"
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

/// A membership lookup that FAILS is an error, for a request and for the watchdog alike (VEZHA-35 PG2c-1b, PG2c-1 QA F-1): the request
/// gates used to read it as "no access" (VEZHA-139's fail-closed `Deny`) and told a legitimate member so when a pool was busy; the failure
/// is the failure of the request now (it still fails closed: nobody is let in), and the watchdog, which must not end a session over it,
/// tells it from a refusal by its status. Both a pool whose statements fail and a pool that cannot connect.
#[tokio::test]
async fn a_failed_membership_lookup_is_an_error_for_a_request_and_for_the_watchdog_never_no_access()
{
    // VEZHA-35 PG2c-1: the membership lookup reads through the access port (its own pools), not the in-tree pool this test used to put
    // on a fault endpoint (a fake server that answers the simple protocol only: it cannot play a database for the repositories' driver).
    // The two failures are the port's own: a statement that failed (`Internal`) and a pool that cannot connect (the composition root's
    // adapters on a port nothing listens on: `Unavailable`).
    struct FailingAccess;
    #[tonic::async_trait]
    impl vezha_application::ClusterAccess for FailingAccess {
        async fn owner(
            &self,
            _cluster: Uuid,
        ) -> Result<Option<vezha_application::ClusterOwner>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn member_role(
            &self,
            _cluster: Uuid,
            _user: Uuid,
        ) -> Result<Option<String>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn holds_grant(
            &self,
            _cluster: Uuid,
            _user: Uuid,
        ) -> Result<bool, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn server_cluster(
            &self,
            _server: Uuid,
        ) -> Result<Option<Uuid>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn server_paused(
            &self,
            _server: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn server_licences(
            &self,
            _server: Uuid,
        ) -> Result<Option<vezha_domain::policy::LicenceFacts>, vezha_application::RepoError>
        {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn licence_of_server_owner(
            &self,
            _server: Uuid,
            _licence: Uuid,
        ) -> Result<Option<bool>, vezha_application::RepoError> {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
        async fn account_standing(
            &self,
            _user: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, vezha_application::RepoError>
        {
            Err(vezha_application::RepoError::Internal(
                "sqlstate XX000".into(),
            ))
        }
    }
    let base = TestApp::unconnected().await.state;
    let state_with = |access: Arc<dyn vezha_application::ClusterAccess>| {
        let mut state = (*base).clone();
        state.ports = Arc::new(vezha_application::Ports {
            cluster_access: access,
            ..(*state.ports).clone()
        });
        state
    };
    let auth = AuthContext {
        user_id: Uuid::new_v4(),
        is_admin: false,
    };
    let cluster = Uuid::new_v4();
    for round in ["statements fail", "no connection"] {
        let state = if round == "statements fail" {
            state_with(Arc::new(FailingAccess))
        } else {
            let ports =
                crate::bootstrap::config::open_pg_adapters("postgres://nobody@127.0.0.1:1/none", 4)
                    .expect("the adapters");
            state_with(ports.cluster_access)
        };
        let err = has_cluster_membership(&state, cluster, &auth)
            .await
            .expect_err("a failed lookup is the failure of the request (and the watchdog is told it failed), never a verdict");
        // a failed statement is the lookup's own 500; no connection is the pool's 503 (VEZHA-214)
        let expected = if round == "no connection" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        assert_eq!(err.status, expected, "{round}");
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
    let mut state = (*TestApp::unconnected().await.state).clone();
    state.business_db = pool;
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let auth = AuthContext {
        user_id: user,
        is_admin: false,
    };
    let platform = AuthContext {
        user_id: user,
        is_admin: true,
    };
    for recheck in [
        SessionRecheck::PlatformAdmin,
        SessionRecheck::RemoteControl {
            server_id: server,
            auth: auth.clone(),
        },
        SessionRecheck::ServerAccess {
            server_id: server,
            auth: auth.clone(),
            full_command_lines: None,
        },
        // a captured platform admin: the flag is not read, so nothing is decided either
        SessionRecheck::RemoteControl {
            server_id: server,
            auth: platform.clone(),
        },
        SessionRecheck::ServerAccess {
            server_id: server,
            auth: platform,
            full_command_lines: None,
        },
    ] {
        assert_eq!(session_tick(&state, user, &recheck).await, KEEP);
    }
}
/// The production re-authentication interval of the watchdog (the pin the paused-clock test below
/// and every other watchdog test rely on).
#[test]
fn the_watchdog_reauthenticates_every_60_seconds() {
    assert_eq!(WS_REAUTH_INTERVAL, StdDuration::from_secs(60));
}

/// The real watchdog on Postgres, the clock moved by jumps (the I/O is real): it ticks every 60 s
/// (the production constant), a revocation is noticed at the NEXT tick and not before, an
/// authorised session is never closed however many ticks pass, and both wrappers (the WebSocket
/// one and the bare future of the SSE stream) behave the same. (VEZHA-33 F1: it ran on the
/// in-memory `Store` on a fully paused clock before; the margins below are 9 s, so the real time
/// that passes between the jumps cannot move a tick.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_watchdog_ticks_every_60_seconds_and_ends_only_a_revoked_session() {
    let world = DatabaseWorld::new(true).await;
    let remote = |who| SessionRecheck::RemoteControl {
        server_id: world.server,
        auth: world.auth(who),
    };
    let member = |who| SessionRecheck::ServerAccess {
        server_id: world.server,
        auth: world.auth(who),
        full_command_lines: None,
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
    let settle = || tokio::time::sleep(StdDuration::from_millis(400));
    // the watchdogs create their intervals before the clock moves
    settle().await;

    // no tick yet: nothing is checked per frame or per second, and not at the start either: the
    // Manager's tunnel is already below the gate and must live until the first tick (a watchdog
    // that ticked immediately would end it here: VEZHA-139 tech lead review)
    advance_the_clock(StdDuration::from_secs(50)).await;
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
    advance_the_clock(StdDuration::from_secs(11)).await;
    wait_until(
        || removed_tunnel.is_finished(),
        "the Manager's tunnel (below the Admin gate) to end at the first tick",
    )
    .await;
    settle().await;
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
    advance_the_clock(StdDuration::from_secs(30)).await;
    settle().await;
    assert!(!demoted_tunnel.is_finished(), "noticed before the tick");
    assert!(!removed_stream.is_finished(), "noticed before the tick");
    advance_the_clock(StdDuration::from_secs(31)).await;
    wait_until(
        || demoted_tunnel.is_finished(),
        "a demoted Admin's tunnel to end at the next tick",
    )
    .await;
    wait_until(
        || removed_stream.is_finished(),
        "a removed member's stream to end at the next tick",
    )
    .await;
    // a demotion does NOT end a stream: the Admin's stream (membership only) is still there
    assert!(
        !admin_stream.is_finished(),
        "a demotion ended a membership-only stream"
    );

    // five more ticks: the Owner, the platform admin and the demoted Admin's stream stay
    for _ in 0..5 {
        advance_the_clock(StdDuration::from_secs(60)).await;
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
    advance_the_clock(StdDuration::from_secs(61)).await;
    for (name, task) in [
        ("owner tunnel", &owner_tunnel),
        ("platform admin tunnel", &platform_tunnel),
        ("admin's stream", &admin_stream),
    ] {
        wait_until(
            || task.is_finished(),
            &format!("{name} to end with its server"),
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// plain tier: a database that drops packets (VEZHA-218)
// ---------------------------------------------------------------------------
//
// A database that REFUSES a connection fails a tick at once (a 503, the session is kept). A
// database whose packets are DROPPED answers nothing: the socket stays open, a statement is
// never answered, and without a bound the tick waits for the operating system (minutes) while
// the session it guards outlives its revocation. `FaultyPostgres::never_answering_a_query` is
// that database without a server: it connects and swallows every statement.

/// A state whose business pool is connected to `fake`, and a user and server nobody knows. VEZHA-35 PG2c-3: every read of a tick (the
/// account's included) is a call of the access port, so the port is an adapter over the same fake (a pool of 24 connections: the
/// tests that tick 24 sessions at once want a connection each); the in-tree pool is connected to it too, to show that it is NOT asked.
async fn state_on(fake: &FaultyPostgres) -> (AppState, Uuid, Uuid) {
    let pool = PgPool::new(fake.url(), "tick-bound-test").await.unwrap();
    let mut state = (*TestApp::unconnected().await.state).clone();
    state.business_db = pool;
    state.ports = Arc::new(vezha_application::Ports {
        cluster_access: crate::pg2c3_standing_tests::adapter_on(fake.url(), 24),
        ..(*state.ports).clone()
    });
    (state, Uuid::new_v4(), Uuid::new_v4())
}

fn rechecks(user: Uuid, server: Uuid) -> [SessionRecheck; 3] {
    let auth = AuthContext {
        user_id: user,
        is_admin: false,
    };
    [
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
    ]
}

/// `session_tick_within` with an outer guard: a regression (no bound) FAILS the test here
/// instead of hanging the plain tier until the operating system gives up on the socket.
async fn tick_within(
    state: &AppState,
    user: Uuid,
    recheck: &SessionRecheck,
    limit: StdDuration,
) -> SessionVerdict {
    tokio::time::timeout(
        StdDuration::from_secs(10),
        session_tick_within(state, user, recheck, limit),
    )
    .await
    .expect("the tick must give up by itself within its bound")
}

/// The tick gives up when its bound runs out, whatever it was waiting for, and keeps the session
/// (the decision of a 503): the status statement of the account check, the first lookup of a gate
/// and the connection a tick has to make first all end at the bound, for every kind of session.
#[tokio::test]
async fn a_tick_that_gets_no_answer_gives_up_within_its_bound_and_keeps_every_kind_of_session() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, user, server) = state_on(&fake).await;
    for recheck in rechecks(user, server) {
        let started = Instant::now();
        let verdict = tick_within(&state, user, &recheck, StdDuration::from_millis(300)).await;
        let waited = started.elapsed();
        assert_eq!(verdict, KEEP, "a tick nobody answers keeps the session");
        assert!(
            waited >= StdDuration::from_millis(300) && waited < StdDuration::from_secs(5),
            "waited {waited:?}"
        );
    }
    assert!(
        fake.swallowed() >= 3,
        "every tick's statement reached the silent database: {}",
        fake.swallowed()
    );
}

/// The bound is a named constant, shorter than the interval (a stuck tick never overlaps the
/// next), and a REFUSAL does not wait for it and is not taken for a stall: a pool whose database
/// is down answers the tick at once, with the verdict it always had, and the connection is not
/// marked.
#[tokio::test]
async fn the_tick_bound_is_named_and_a_refused_connection_does_not_wait_for_it() {
    assert_eq!(SESSION_TICK_TIMEOUT, StdDuration::from_secs(10));
    assert!(
        SESSION_TICK_TIMEOUT < WS_REAUTH_INTERVAL,
        "a stuck tick must not run into the next one"
    );
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let (state, user, server) = state_on(&fake).await;
    let pool = state.business_db.clone();
    fake.cut();
    wait_until_closed(&pool).await;
    assert!(pool.get().await.is_err(), "premise: the database refuses");
    let generation = pool.generation();
    for recheck in rechecks(user, server) {
        let started = Instant::now();
        let verdict = session_tick_within(&state, user, &recheck, StdDuration::from_secs(60)).await;
        assert_eq!(verdict, KEEP);
        assert!(
            started.elapsed() < StdDuration::from_secs(5),
            "a refusal must not wait for the bound: {:?}",
            started.elapsed()
        );
    }
    assert_eq!(pool.generation(), generation, "nothing was replaced");
    assert_eq!(
        pool.health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refusal is not a stall"
    );
}

/// What happens to the connection after a tick (VEZHA-218; VEZHA-35 PG2c-3: the tick's connection is a connection of the access
/// adapter, whose call is condemned until it ends: a call that is dropped when the bound runs out closes its connection, it is not
/// handed out again). One that did not answer in time is replaced by the next tick's call (a statement may sit unanswered in front
/// of every later one, on a socket that looks open); the in-tree pool is not asked by a tick, but a tick that GAVE UP retires the
/// in-tree connections that existed when it began (they are the ones an outage can have left dead), and one that ANSWERED, even
/// with an error, leaves it alone: the same verdict as ever.
#[tokio::test]
async fn a_connection_that_stalled_a_tick_is_replaced_and_one_that_answered_is_kept() {
    // stalled: replaced
    let silent = FaultyPostgres::never_answering_a_query().await;
    let (state, user, server) = state_on(&silent).await;
    let pool = state.business_db.clone();
    let recheck = &rechecks(user, server)[1];
    let first = pool.generation();
    let in_tree = silent.accepted();
    let limit = StdDuration::from_millis(200);
    assert_eq!(tick_within(&state, user, recheck, limit).await, KEEP);
    assert_eq!(
        silent.accepted(),
        in_tree + 1,
        "the tick used a connection of the access adapter"
    );
    assert_eq!(tick_within(&state, user, recheck, limit).await, KEEP);
    assert_eq!(
        silent.accepted(),
        in_tree + 2,
        "the next tick asked on a new connection: the stalled one was closed, not handed out again"
    );
    // the in-tree pool was never asked by a tick, but a tick that gave up tells it (the connections that existed when the tick
    // began are not to be trusted: the first request after the network is back must find a replacement, not a connection that
    // never answers): the connection of `first` is retired, nothing was replaced yet, and the next caller gets a NEW connection,
    // which it keeps
    assert_eq!(pool.generation(), first);
    assert_eq!(
        pool.health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst),
        first,
        "the in-tree connection that existed when the ticks began is retired"
    );
    assert!(pool.get().await.is_ok());
    assert!(pool.get().await.is_ok());
    assert_eq!(pool.generation(), first + 1, "one replacement, then kept");
    assert_eq!(silent.accepted(), in_tree + 3);

    // answered, with an error: the verdict is the one of a 503 for every kind of session, the in-tree pool is untouched
    let failing = FaultyPostgres::answering_every_query_with_an_error().await;
    let (state, user, server) = state_on(&failing).await;
    let pool = state.business_db.clone();
    let generation = pool.generation();
    for recheck in rechecks(user, server) {
        for _ in 0..2 {
            let verdict =
                session_tick_within(&state, user, &recheck, StdDuration::from_secs(30)).await;
            assert_eq!(verdict, KEEP);
        }
    }
    assert_eq!(pool.generation(), generation);
    assert_eq!(
        pool.health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// The replacement of a stalled connection does not wait for the statements that are stuck on it
/// (a request of the application that began before the network dropped holds a share of the
/// connection for as long as it waits, which on a silent socket is minutes): in a pool that held
/// a lock for the length of a statement the revoked session would outlive its revocation for as
/// long as ANY request was stuck. The stuck statement is left alone.
#[tokio::test]
async fn a_statement_stuck_on_a_stalled_connection_does_not_hold_back_its_replacement() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    let stuck_on = pool.get().await.unwrap();
    let stuck_generation = pool.generation();
    let stuck = tokio::spawn(async move { stuck_on.query_opt("SELECT 1", &[]).await.map(|_| ()) });
    wait_until(
        || fake.swallowed() >= 1,
        "the request's statement to reach the dead end",
    )
    .await;
    assert!(pool.mark_stalled(stuck_generation), "the first report");
    let replacement = tokio::time::timeout(StdDuration::from_secs(5), pool.get())
        .await
        .expect("the replacement must not wait for the stuck statement")
        .expect("a new connection");
    assert_eq!(fake.accepted(), 2, "the stalled connection was replaced");
    drop(replacement);
    assert!(
        !stuck.is_finished(),
        "the stuck statement is still waiting on the old connection"
    );
    stuck.abort();
}

/// An outage is logged once per STALLED CONNECTION, not once per report (see
/// `a_report_about_a_replaced_connection_does_not_condemn_its_replacement`). Since VEZHA-33 every tick had a connection of its own
/// (exclusive checkout), so two sessions whose ticks gave up together warned once each; since VEZHA-35 PG2c-3 the tick's connections
/// are the access adapter's and the in-tree pool is told about the stall by the newest connection that existed when the tick began,
/// the same for both sessions: ONE warning for the outage, the second report is at debug.
#[tokio::test]
async fn sessions_that_stall_on_connections_of_their_own_log_one_warning_each() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, _, server) = state_on(&fake).await;
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    let limit = StdDuration::from_millis(300);
    let tick = |user: Uuid| {
        let recheck = rechecks(user, server)[1].clone();
        let state = &state;
        async move { tick_within(state, user, &recheck, limit).await }
    };
    let (a, b) = tokio::join!(tick(first), tick(second));
    assert_eq!((a, b), (KEEP, KEEP));
    let warnings: Vec<String> = log
        .text()
        .lines()
        .filter(|line| line.contains(&first.to_string()) || line.contains(&second.to_string()))
        .map(str::to_string)
        .collect();
    // VEZHA-35 PG2c-3: the ticks' connections are the access adapter's, each its own, and the in-tree pool is told about the
    // outage by the connection that existed when the tick began (the same one for both sessions): one warning per OUTAGE, the
    // second session's report about the same stall is at debug ("one warning per stalled connection, not one per open session")
    assert_eq!(
        warnings.len(),
        1,
        "one warning per outage, the other session's report is at debug: {warnings:#?}"
    );
    for warning in &warnings {
        assert!(
            warning.contains("no answer from the database within its bound")
                && warning.contains("keeping the session"),
            "{warnings:#?}"
        );
    }
}

/// The real watchdog, both wrappers, on a database that connects and never answers, on a paused
/// clock and with the production bound: the first tick (61 s) hangs on its statement, 11 more
/// seconds and it gives up, the session is still there, and the watchdog is not stuck: the next
/// tick (60 s later) asks on a NEW connection, which is what a loop that was still waiting on the
/// first tick could never do.
#[tokio::test]
async fn the_watchdog_gives_up_on_a_tick_nobody_answers_and_asks_again_at_the_next() {
    for kind in [Kind::Tunnel, Kind::Stream, Kind::StreamWithCommandLines] {
        let fake = FaultyPostgres::never_answering_a_query().await;
        let (state, user, server) = state_on(&fake).await;
        // (the in-tree pool's own connection is the first one the fake accepted; the ticks' are the access adapter's, PG2c-3)
        let base = fake.accepted();
        let state = Arc::new(state);
        let auth = AuthContext {
            user_id: user,
            is_admin: false,
        };
        let task = match kind {
            Kind::Tunnel => tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                user,
                SessionRecheck::RemoteControl {
                    server_id: server,
                    auth,
                },
                std::future::pending::<()>(),
            )),
            Kind::Stream | Kind::StreamWithCommandLines => tokio::spawn(session_watchdog(
                state.clone(),
                user,
                stream_recheck(kind, server, auth),
            )),
        };
        // let the watchdog create its interval before the clock moves
        tokio::time::sleep(StdDuration::from_millis(100)).await;

        let_the_watchdog_run().await;
        wait_until(|| fake.swallowed() >= 1, "the first tick's statement").await;
        assert_eq!(
            fake.accepted(),
            base + 1,
            "{kind:?}: the first tick is on a connection of the access adapter"
        );
        assert!(
            !task.is_finished(),
            "{kind:?}: a tick that waits ends nothing"
        );

        // the bound runs out
        advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
        tokio::time::sleep(StdDuration::from_millis(100)).await;
        assert!(!task.is_finished(), "{kind:?}: expiry keeps the session");

        // the next tick: a new connection, its statement swallowed again, the bound again
        let_the_watchdog_run().await;
        eprintln!(
            "pg2c3 watchdog | {kind:?}: before the next tick's statement: accepted {} (base {base}), swallowed {}",
            fake.accepted(),
            fake.swallowed()
        );
        // (the next tick's statement reaches the silent end again: the watchdog is not stuck on the first tick. That the call of a
        // tick that was dropped at its bound leaves no stalled connection behind, and the next call opens a new one, is pinned by the
        // adapter's own `pg2c3_tick_stall`; under this test's jumps of the clock the adapter's timers run ahead of its I/O)
        wait_until(|| fake.swallowed() >= 2, "the next tick's statement").await;
        assert!(
            fake.accepted() >= base + 1,
            "{kind:?}: the ticks are on the access adapter's connections"
        );
        advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
        tokio::time::sleep(StdDuration::from_millis(100)).await;
        assert!(
            !task.is_finished(),
            "{kind:?}: an outage that lasts keeps the session (VEZHA-214)"
        );
        task.abort();
    }
}

// ---------------------------------------------------------------------------
// plain tier: QA of VEZHA-218
// ---------------------------------------------------------------------------

/// Which connection a report condemns. A tick that began on a connection and gives up after the
/// pool has replaced it (another tick's bound ran out earlier, or the enrolment retry reconnected)
/// reports THAT connection, which is gone: the replacement is not condemned for it, and a stale
/// report cannot undo the condemnation of a newer connection.
#[tokio::test]
async fn a_report_about_a_replaced_connection_does_not_condemn_its_replacement() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    pool.get().await.unwrap();
    let old = pool.generation();
    pool.force_reconnect().await;
    assert_eq!(pool.generation(), old + 1);
    assert!(
        pool.mark_stalled(old),
        "the first report about the old connection"
    );
    assert!(
        !pool.mark_stalled(old),
        "the second report about it is not a first one"
    );
    pool.get().await.unwrap();
    let current = pool.generation();
    assert_eq!(current, old + 1);
    assert_eq!(fake.accepted(), 2, "the replacement was not condemned");

    // the newer connection is condemned (a first report); a late report about the old one
    // must not take that back
    assert!(pool.mark_stalled(current));
    assert!(!pool.mark_stalled(old));
    pool.get().await.unwrap();
    assert_eq!(pool.generation(), current + 1);
    assert_eq!(fake.accepted(), 3, "the condemned connection was replaced");

    // 0 = unknown: the connection the pool holds now, once
    assert!(pool.mark_stalled(0));
    assert!(!pool.mark_stalled(0));
}

/// VEZHA-35 PG2c-3: `mark_generation_stalled(n)` retires EVERY connection with an id up to `n` (the idle ones now, the ones a
/// caller holds when it lets go, its place given back at once) and no connection made after `n` was read; a first report is
/// answered once per id. Three connections are open (1, 2, 3): the report at 2 closes the two older ones, the newest is kept.
#[tokio::test]
async fn a_generation_report_retires_every_older_connection_and_only_those() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    // three connections at once (ids x, x + 1, x + 2; the pool of `state_on` is big enough) and then two of them idle
    let (a, b, c) = (
        pool.get().await.unwrap(),
        pool.get().await.unwrap(),
        pool.get().await.unwrap(),
    );
    let (x, c_id) = (
        a.id().min(b.id()).min(c.id()),
        a.id().max(b.id()).max(c.id()),
    );
    let opened = fake.accepted();
    assert_eq!(
        c_id,
        pool.generation(),
        "the newest connection is the third"
    );
    drop(a);
    drop(b);
    // the report at the second: the two idle ones (the older two) are closed, the held one (the newest, made after the id that was read) is not touched
    assert!(pool.mark_generation_stalled(c_id - 1), "the first report");
    assert!(!pool.mark_generation_stalled(c_id - 1), "the second is not");
    assert_eq!(
        pool.health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst),
        c_id - 1
    );
    assert_eq!(fake.accepted(), opened, "retiring opens nothing");
    drop(c);
    // the newest connection goes back to the pool and is the one handed out again: nothing is opened
    let again = pool.get().await.unwrap();
    assert_eq!(
        again.id(),
        c_id,
        "the connection made after the report's id is kept"
    );
    assert_eq!(fake.accepted(), opened);
    // a connection a caller HOLDS when its id is reported is closed when it is let go, and its place is free at once
    let second = pool.get().await.unwrap();
    assert!(
        second.id() > c_id,
        "a second connection is a new one: {}",
        second.id()
    );
    assert!(pool.mark_generation_stalled(second.id()));
    drop(again);
    drop(second);
    let after = pool.get().await.unwrap();
    assert!(
        after.id() > c_id + 1,
        "no connection reported up to the last id is handed out again: {} (the oldest was {x})",
        after.id()
    );
}

/// The same, through a real tick: it is waiting on its connection when something replaces the in-tree pool's connection
/// (`force_reconnect`, as the enrolment retry does), its bound runs out, and the connection that was put in place meanwhile is left
/// alone. VEZHA-35 PG2c-3: the tick's statement is on the access adapter's connection, not on the in-tree pool's, so the tick has no
/// connection of its own in the in-tree pool to condemn; what it reports is the newest in-tree connection that existed when it began
/// (`first`), which `force_reconnect` has already replaced: the replacement, made after the tick began, stays and is not marked, and
/// the tick's own connection is the one that is closed (the next call of the adapter opens a new one).
#[tokio::test]
async fn a_tick_that_gives_up_on_a_replaced_connection_leaves_the_new_one_alone() {
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, user, server) = state_on(&fake).await;
    let state = Arc::new(state);
    let pool = state.business_db.clone();
    let first = pool.generation();
    let base = fake.accepted();
    let recheck = rechecks(user, server)[1].clone();
    let tick = tokio::spawn({
        let state = state.clone();
        async move { session_tick_within(&state, user, &recheck, StdDuration::from_millis(600)).await }
    });
    wait_until(
        || fake.swallowed() >= 1,
        "the tick's statement to reach the dead end",
    )
    .await;
    // (a pool that waited for the stuck statement of the tick would never get here)
    tokio::time::timeout(StdDuration::from_secs(5), pool.force_reconnect())
        .await
        .expect("the replacement must not wait for the statement stuck on the old connection");
    assert_eq!(pool.generation(), first + 1);
    let verdict = tokio::time::timeout(StdDuration::from_secs(10), tick)
        .await
        .expect("the tick must give up by itself within its bound")
        .unwrap();
    assert_eq!(verdict, KEEP);
    assert_eq!(pool.generation(), first + 1);
    pool.get().await.unwrap();
    assert_eq!(pool.generation(), first + 1);
    assert_eq!(
        pool.health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst),
        first,
        "the tick retired the connection that existed when it began (`first`, already replaced by `force_reconnect`: nothing to close); the replacement, made after the tick began, is not marked"
    );
    assert_eq!(
        fake.accepted(),
        base + 2,
        "the adapter's connection of the tick and the in-tree pool's replacement; the replacement stays"
    );
}

/// Callers that find the connection lost queue on one reconnect and share its result: 32 at
/// once make ONE new connection (a reconnect storm would make 32), all get the same one.
#[tokio::test]
async fn callers_that_find_the_connection_lost_share_one_reconnect() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    fake.cut();
    wait_until_closed(&pool).await;
    fake.restore();
    let before = fake.accepted();
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let pool = pool.clone();
        // the identity of the connection a caller got
        callers.spawn(async move { pool.get().await.map(|connection| connection.id() as usize) });
    }
    let mut generations = Vec::new();
    while let Some(done) = callers.join_next().await {
        generations.push(done.unwrap().expect("a caller got a connection"));
    }
    assert_eq!(generations.len(), 32);
    assert!(
        generations.iter().all(|g| *g == generations[0]),
        "{generations:?}"
    );
    assert_eq!(fake.accepted(), before + 1, "one reconnect for all callers");
}

/// A reconnect that fails leaves the pool usable: the lock of the reconnect is not kept, the old
/// state is untouched, and the next caller after the database is back replaces the connection.
/// A connection that is condemned but still OPEN is not handed out meanwhile either: the callers
/// get the pool's error until a connection can be made. That is DECIDED, not an accident (the TL
/// review of VEZHA-218): a connection that a tick gave up on is suspect by definition, a
/// statement on it may be answered never (a network that drops packets: the very case that
/// condemns), and a caller that is answered with an error at once is better served than one that
/// hangs behind it for as long as the operating system takes; a database that is only slow gets
/// its connection replaced as soon as it can accept one.
#[tokio::test]
async fn a_failed_reconnect_leaves_the_pool_usable_and_the_next_get_recovers() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    let first = pool.get().await.unwrap();
    let first_generation = pool.generation();
    assert!(pool.mark_stalled(first_generation));
    fake.refuse_new_connections();
    for _ in 0..3 {
        let refused = tokio::time::timeout(StdDuration::from_secs(5), pool.get())
            .await
            .expect("a refused reconnect answers at once, the reconnect lock is not kept");
        assert!(
            refused.is_err(),
            "the condemned connection is not handed out"
        );
    }
    assert!(!first.is_closed(), "premise: the old socket is still open");
    assert_eq!(pool.generation(), first_generation, "nothing was replaced");
    assert_eq!(fake.accepted(), 1 + 3, "every caller tried to reconnect");

    fake.restore();
    // (`first` is still held here: a replacement that waited for its holders would hang this)
    let fresh = tokio::time::timeout(StdDuration::from_secs(5), pool.get())
        .await
        .expect("the replacement must not wait for the holder of the old connection")
        .expect("the pool recovers");
    assert_eq!(pool.generation(), first_generation + 1);
    let err = fresh.query_opt("SELECT 1", &[]).await.unwrap_err();
    assert!(err.as_db_error().is_some(), "the new connection answers");
    // (a connection of its own per holder since VEZHA-33: given back, it is the one the next get reuses)
    drop(fresh);
    assert!(pool.get().await.is_ok());
    assert_eq!(fake.accepted(), 1 + 3 + 1, "one successful reconnect");
}

/// Callers that queue on a reconnect that FAILS share its failure (VEZHA-218 TL review): against a
/// database that does not answer an attempt lasts the whole connect bound (10 s), and callers that
/// each made an attempt of their own would be served one bound apart, the last one minutes late.
/// 16 callers at once make ONE attempt and all get the pool's error; the next caller after it
/// tries again, and the pool recovers when the database is back.
#[tokio::test]
async fn callers_that_wait_for_a_reconnect_that_fails_share_its_failure() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let (state, _, _) = state_on(&fake).await;
    let pool = state.business_db.clone();
    pool.get().await.unwrap();
    assert!(pool.mark_stalled(pool.generation()));
    fake.refuse_new_connections();
    let before = fake.accepted();
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let pool = pool.clone();
        callers.spawn(async move { pool.get().await.is_err() });
    }
    let mut failed = 0;
    while let Some(done) = callers.join_next().await {
        assert!(
            done.unwrap(),
            "a caller got a connection from a refusing database"
        );
        failed += 1;
    }
    assert_eq!(failed, 16);
    assert_eq!(
        fake.accepted(),
        before + 1,
        "one attempt for all the callers that waited for it"
    );
    assert!(pool.get().await.is_err());
    assert_eq!(fake.accepted(), before + 2, "the next caller tries again");
    fake.restore();
    assert!(pool.get().await.is_ok(), "the pool recovers");
    assert_eq!(fake.accepted(), before + 3);
}

/// Many open sessions whose ticks wait on a database that never answers: the bound runs out for all,
/// ONE warning per tick that gave up, and the next round needs NEW connections (the stalled ones were
/// closed), whose own stall is again one warning each (VEZHA-218; PG2c-3: the ticks' connections are
/// the access adapter's).
#[tokio::test]
async fn many_sessions_on_one_stalled_connection_cost_one_reconnect_and_one_warning_per_round() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let fake = FaultyPostgres::never_answering_a_query().await;
    let (state, _, server) = state_on(&fake).await;
    // a connection of its own per tick (exclusive checkout of the access adapter's pool of 24: `state_on`)
    let base = fake.accepted();
    let users: Vec<Uuid> = (0..24).map(|_| Uuid::new_v4()).collect();
    let mine = |log: &str| {
        log.lines()
            .filter(|line| users.iter().any(|user| line.contains(&user.to_string())))
            .count()
    };
    let round = || async {
        let ticks = users.iter().map(|user| {
            let recheck = rechecks(*user, server)[1].clone();
            let state = &state;
            async move { tick_within(state, *user, &recheck, StdDuration::from_millis(500)).await }
        });
        futures_util::future::join_all(ticks).await
    };
    let verdicts = round().await;
    assert!(verdicts.iter().all(|v| *v == KEEP));
    // (PG2c-3: the ticks' connections are the access adapter's, which opens its connections one attempt at a time: within the bound of
    // the ticks it has made a few of them, not 24; what the adapter does with the connection of a call dropped at its bound is pinned
    // by its own tests, `pg2c3_tick_stall`: the next call opens a NEW connection)
    let first_round = fake.accepted();
    assert!(
        first_round > base,
        "the ticks used connections of the access adapter, not the in-tree pool's: {first_round} accepted, {base} before"
    );
    assert!(fake.swallowed() >= 1, "{}", fake.swallowed());
    assert_eq!(
        mine(&log.text()),
        1,
        "one warning for the outage (the stall is reported once, by the in-tree connection that existed when the ticks began), however many ticks gave up"
    );

    let verdicts = round().await;
    assert!(verdicts.iter().all(|v| *v == KEEP));
    assert!(
        fake.accepted() > first_round,
        "the stalled connections were closed, not handed out again: the second round needed new ones ({} after {first_round})",
        fake.accepted()
    );
    // (the in-tree pool was told about the outage once, by the connection that existed when the first round began; the second
    // round's ticks gave up on the same one: still the one warning of the outage)
    assert_eq!(
        mine(&log.text()),
        1,
        "the second round's ticks gave up too, about the same outage: no second warning"
    );
}

/// A slow answer is not a stall, an absent one is. At `SESSION_TICK_TIMEOUT - 1 s` of the
/// production bound the database answers (with an error: a tick that could not read the status,
/// a 503, keeps the session) and the connection is NOT condemned; `+ 1 s` after the bound the tick
/// has given up, the connection is condemned and replaced, and the late answer changes nothing.
/// A paused clock jumps the time, the answer is real I/O.
#[tokio::test]
async fn an_answer_just_inside_the_bound_is_not_a_stall_and_none_just_after_it_is() {
    for in_time in [true, false] {
        let fake = FaultyPostgres::answering_after_release().await;
        let (state, user, server) = state_on(&fake).await;
        let state = Arc::new(state);
        let pool = state.business_db.clone();
        let first = pool.generation();
        let recheck = rechecks(user, server)[1].clone();
        let tick = tokio::spawn({
            let state = state.clone();
            async move { session_tick(&state, user, &recheck).await }
        });
        wait_until(|| fake.swallowed() >= 1, "the statement to be held").await;
        if in_time {
            advance_the_clock(SESSION_TICK_TIMEOUT - StdDuration::from_secs(1)).await;
            assert!(!tick.is_finished(), "9 s: the tick still waits");
            fake.release();
        } else {
            advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
        }
        let verdict = tokio::time::timeout(StdDuration::from_secs(10), tick)
            .await
            .expect("the tick ends")
            .unwrap();
        assert_eq!(verdict, KEEP, "in_time={in_time}");
        // VEZHA-35 PG2c-3: the tick's statement was the access adapter's, so the in-tree pool is neither marked nor replaced either
        // way (what the adapter does with its own connection after a call that was dropped is the adapter's own test)
        let stalled = pool
            .health
            .stalled
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(stalled, 0, "the tick asked nothing of the in-tree pool");
        assert_eq!(pool.generation(), first);
        if !in_time {
            fake.release(); // the late answer is discarded
        }
        assert!(pool.get().await.is_ok());
        assert_eq!(pool.generation(), first, "the in-tree connection is kept");
        if in_time {
            // the in-tree pool's connection and the one connection of the adapter, which answered (with an error) and was kept
            assert_eq!(fake.accepted(), 2, "in time: no connection was replaced");
        }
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
            // the platform admin is STORED as one (VEZHA-219: the tick reads the flag)
            let admin = *name == "platform";
            client
                .batch_execute(&format!(
                    "INSERT INTO app_users (id, email, password, name, is_admin) \
                     VALUES ('{id}', '{name}@recheck.test', 'x', '{name}', {admin})"
                ))
                .await
                .unwrap();
        }
        let sql = format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES \
               ('{cluster}', '{owner}', 'c', 300), ('{other_cluster}', '{other_owner}', 'other', 300); \
             INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's'); \
             INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
               VALUES ('{licence}', '{owner}', 'Level360', '2020-01-01', 12, '2099-12-31', '{owner}'); \
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
               VALUES (gen_random_uuid(), '{server}', '{licence}', '2020-01-01'); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{cluster}', '{admin}', 'Admin'), ('{cluster}', '{manager}', 'Manager'), \
               ('{cluster}', '{viewer}', 'Viewer'), ('{cluster}', '{grant_viewer}', 'Viewer')",
            // a licence in force: the remote-control sessions need one since VEZHA-146
            licence = Uuid::new_v4(),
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

    async fn store_the_platform_admin_flag(&self) {
        self.sql(&format!(
            "UPDATE app_users SET is_admin = true WHERE id = '{}'",
            self.user(Who::Platform)
        ))
        .await;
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

/// The historical-metrics stream is let in by `require_server_cluster_admin_db` (after the status
/// check of `require_user_from_token`) and cut by the `RemoteControl` recheck (VEZHA-220). They
/// are two implementations of one rule, so a change to either must not leave a user the stream
/// lets in and the tick ends at once, or the other way round: every user of the table, in every
/// scenario of it, with and without the legacy grants table, is asked both ways.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree() {
    let mut compared = 0;
    for grants_table in [true, false] {
        for scenario in SCENARIOS {
            if matches!(scenario.change, Change::DeleteGrant(_)) && !grants_table {
                continue;
            }
            let world = DatabaseWorld::new(grants_table).await;
            world.apply(scenario.change).await;
            for who in ALL
                .into_iter()
                .filter(|w| grants_table || !matches!(w, Who::GrantOnly | Who::GrantViewer))
            {
                let auth = world.auth(who);
                let user = auth.user_id;
                // what the route does at the start: the account, then the Admin gate
                let admitted = reject_if_blocked_or_deleted(world.state(), &user)
                    .await
                    .is_ok()
                    && require_server_cluster_admin_db(world.state(), None, world.server(), &auth)
                        .await
                        .is_ok();
                // (BERSERK fix batch 2: the history stream has its own recheck, which is the
                // Admin gate alone; `RemoteControl` also asks the paused / licence gate)
                let recheck = SessionRecheck::AdminHistory {
                    server_id: world.server(),
                    auth,
                };
                let kept = session_tick(world.state(), user, &recheck).await == KEEP;
                assert_eq!(
                    admitted, kept,
                    "{} (grants table: {grants_table}): {who:?}: the route admits={admitted}, the tick keeps={kept}",
                    scenario.name
                );
                compared += 1;
            }
        }
    }
    assert!(compared > 100, "only {compared} cases were compared");
}

/// A gate that cannot be ASKED is not a gate that says no. The status lookup passes (`app_users`
/// is fine) and one table of the gate is unreadable, which is what a failing statement in the
/// middle of a tick looks like: the verdict is KEEP for both kinds of session, and the next tick,
/// with the table back, decides again. The Owner row (membership by `clusters`) and the Admin row
/// (membership by `cluster_members`) are the ones a gate that folded the failure into "no access"
/// (the request gates' former fail-closed `Deny`) would END.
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
    /// The stream that STARTED with full process command lines (VEZHA-215): its tick asks the
    /// role ladder as well, a removed member must end it all the same.
    StreamWithCommandLines,
}

/// The re-check a `Kind::Stream*` runs.
fn stream_recheck(kind: Kind, server: Uuid, auth: AuthContext) -> SessionRecheck {
    SessionRecheck::ServerAccess {
        server_id: server,
        auth,
        full_command_lines: matches!(kind, Kind::StreamWithCommandLines)
            .then(|| Arc::new(AtomicBool::new(true))),
    }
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
        Kind::Stream | Kind::StreamWithCommandLines => tokio::spawn(session_watchdog(
            app.state.clone(),
            user,
            stream_recheck(kind, server, auth),
        )),
    };
    // let the watchdog create its interval before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // the user is removed from the cluster WHILE the database cannot be reached
    endpoint.cut();
    wait_until_closed(&app.state.business_db.clone()).await;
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
        "{kind:?}: the outage lasts, so does the session (2 unanswered ticks, below the limit: VEZHA-214)"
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

/// The database is unreachable because its packets are DROPPED, not refused (VEZHA-218): the
/// connection of the pool stays open, a statement on it is never answered. A member is removed
/// meanwhile. Every tick that cannot be answered gives up at its bound and keeps the session;
/// the first tick after the network is back asks on a fresh connection (the old socket is dead
/// for good) and closes the revoked session. `Tunnel` is the WebSocket wrapper, `Stream` the
/// bare future the SSE stream is cut by. Production bounds, paused clock.
async fn blackhole_then_revocation(kind: Kind) {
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
        Kind::Stream | Kind::StreamWithCommandLines => tokio::spawn(session_watchdog(
            app.state.clone(),
            user,
            stream_recheck(kind, server, auth),
        )),
    };
    // let the watchdog create its interval before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // the member is removed WHILE the network drops every packet
    endpoint.blackhole();
    client
        .batch_execute(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{user}'"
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
    assert!(
        !task.is_finished(),
        "{kind:?}: a tick that waits ends nothing"
    );
    // ... until its bound runs out; it keeps the session (it used to wait for the operating
    // system, which gives up on a silent socket after many minutes)
    advance_the_clock(SESSION_TICK_TIMEOUT + StdDuration::from_secs(1)).await;
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert!(
        !task.is_finished(),
        "{kind:?}: a tick nobody answers must not end the session"
    );

    // the next tick needs a new connection (the old one is condemned) and the network still
    // drops everything: it is cut at its bound as well, the session is still kept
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
        !task.is_finished(),
        "{kind:?}: the outage lasts, so does the session (2 unanswered ticks, below the limit: VEZHA-214)"
    );

    // the network is back: the next tick can reach the database and closes the revoked session
    endpoint.restore();
    let_the_watchdog_run().await;
    wait_until(
        || task.is_finished(),
        "the removed member's session to end at the first tick that can ask",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blackhole_cannot_hold_a_removed_admins_tunnel_past_the_first_tick_that_can_ask() {
    blackhole_then_revocation(Kind::Tunnel).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blackhole_cannot_hold_a_removed_members_stream_past_the_first_tick_that_can_ask() {
    blackhole_then_revocation(Kind::Stream).await;
}

/// VEZHA-214 against the real database: the bound on the unanswered ticks, with the limit at 3.
/// A cut database; a member's (Viewer's) stream and its count: two unanswered ticks, an answered
/// one (the database is back: the member is still a member, so the session is kept and the count
/// is RESET), two more unanswered ones (4 in all, but not 3 in a row: still open), and the third
/// in a row ends it. Five administrators' sessions (the Admin's tunnel, the Admin's stream with
/// full command lines, a platform admin's dashboard socket and stream, an Admin member's
/// tunnel) are open throughout, through the answered tick too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_unanswered_ticks_end_a_members_session_at_the_limit_an_answer_resets_and_admins_stay() {
    let (db, _client, users, _cluster, _other, server) = DatabaseWorld::seed(false).await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let pool = app.state.business_db.clone();
    let mut state = (*app.state).clone();
    state.session_unanswered_tick_limit = 3;
    let state = Arc::new(state);
    let (log, _guard) = crate::auth_db_outage_tests::capture_warnings();
    let auth = |name: &str, is_admin: bool| AuthContext {
        user_id: users[name],
        is_admin,
    };
    let viewer = users["viewer"];
    let member_stream = tokio::spawn(session_watchdog(
        state.clone(),
        viewer,
        stream_recheck(Kind::Stream, server, auth("viewer", false)),
    ));
    let admins = vec![
        (
            "admin tunnel",
            tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                users["admin"],
                SessionRecheck::RemoteControl {
                    server_id: server,
                    auth: auth("admin", false),
                },
                std::future::pending::<()>(),
            )),
        ),
        (
            "admin stream with command lines",
            tokio::spawn(session_watchdog(
                state.clone(),
                users["admin"],
                stream_recheck(Kind::StreamWithCommandLines, server, auth("admin", false)),
            )),
        ),
        (
            "platform dashboard",
            tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                users["platform"],
                SessionRecheck::PlatformAdmin,
                std::future::pending::<()>(),
            )),
        ),
        (
            "platform stream",
            tokio::spawn(session_watchdog(
                state.clone(),
                users["platform"],
                stream_recheck(Kind::Stream, server, auth("platform", true)),
            )),
        ),
        (
            "owner tunnel",
            tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                users["owner"],
                SessionRecheck::RemoteControl {
                    server_id: server,
                    auth: auth("owner", false),
                },
                std::future::pending::<()>(),
            )),
        ),
    ];
    // let the watchdogs create their intervals before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // a tick that gets through (each of the six sessions asks) and one that cannot
    let tick = || async {
        let_the_watchdog_run().await;
        tokio::time::sleep(StdDuration::from_millis(500)).await;
    };
    endpoint.cut();
    wait_until_closed(&pool).await;
    tick().await;
    tick().await;
    assert!(!member_stream.is_finished(), "2 unanswered ticks: kept");

    endpoint.restore();
    answered_tick(&endpoint).await;
    assert!(
        !member_stream.is_finished(),
        "the database answered: the member is still a member, the session stays"
    );

    endpoint.cut();
    wait_until_closed(&pool).await;
    tick().await;
    tick().await;
    assert!(
        !member_stream.is_finished(),
        "2 unanswered ticks after an answered one: the count was reset, not 4 in a row"
    );
    tick().await;
    // a POLLED wait, not the fixed 500 ms of `tick`: on a loaded host (Postgres on one CPU, a CPU
    // burner next to it) the third tick did not finish within 500 ms (VEZHA-37 TL review)
    wait_until(
        || member_stream.is_finished(),
        "the 3rd unanswered tick in a row to end the member's session",
    )
    .await;
    let log = log.text();
    assert!(
        log.contains("SESSION_UNANSWERED_TICK_LIMIT")
            && log.contains(&viewer.to_string())
            && log.contains("unanswered_ticks=3"),
        "the end is logged: {log}"
    );

    // the outage goes on, far past the limit: the administrators' sessions stay
    for _ in 0..4 {
        tick().await;
    }
    for (name, task) in &admins {
        assert!(!task.is_finished(), "{name}: exempt from the bound");
    }
    // and they are still decided by a tick that can ask: the database is back, the sessions
    // are all still authorised
    endpoint.restore();
    tick().await;
    for (name, task) in &admins {
        assert!(!task.is_finished(), "{name}: still authorised, still open");
    }
    for (_, task) in admins {
        task.abort();
    }
}

/// The tick itself, on the pool the application uses, through a network that drops packets: the
/// statement in flight is cancelled at the bound (the tick keeps the session in the time it was
/// given, whichever kind it is), the cancelled connection is not asked again, and the very next
/// tick after the network heals, on the SAME pool, asks on a new connection and ends the session
/// of the member who was removed meanwhile: the answers of the table, not a stale one. A healthy
/// member is kept by the same tick.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_cancelled_tick_then_the_heal_ends_the_removed_session_on_a_new_connection() {
    let (db, client, users, cluster, _other, server) = DatabaseWorld::seed(false).await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let pool = app.state.business_db.clone();
    let recheck = |name: &str, member: bool| {
        let auth = AuthContext {
            user_id: users[name],
            is_admin: false,
        };
        if member {
            SessionRecheck::ServerAccess {
                server_id: server,
                auth,
                full_command_lines: None,
            }
        } else {
            SessionRecheck::RemoteControl {
                server_id: server,
                auth,
            }
        }
    };
    let limit = StdDuration::from_millis(500);
    // healthy network: the tick answers (the admin is an Admin)
    assert_eq!(
        session_tick_within(&app.state, users["admin"], &recheck("admin", false), limit).await,
        KEEP
    );
    let first_connection = pool.generation();
    client
        .batch_execute(&format!(
            "DELETE FROM cluster_members WHERE cluster_id = '{cluster}' AND user_id = '{}'",
            users["admin"]
        ))
        .await
        .unwrap();
    endpoint.blackhole();

    // cancelled at the bound, for the gate of each kind of session
    for member in [false, true] {
        let started = Instant::now();
        let verdict = tokio::time::timeout(
            StdDuration::from_secs(25),
            session_tick_within(&app.state, users["admin"], &recheck("admin", member), limit),
        )
        .await
        .expect("the tick must give up by itself within its bound");
        let waited = started.elapsed();
        assert_eq!(
            verdict, KEEP,
            "member={member}: the removal is not seen yet"
        );
        assert!(
            waited >= limit && waited < StdDuration::from_secs(5),
            "member={member}: waited {waited:?}"
        );
    }
    assert!(
        endpoint.swallowed() >= 1,
        "the statement reached the black hole"
    );
    assert_eq!(
        pool.generation(),
        first_connection,
        "still the first connection"
    );

    // the network heals: the same pool, the next tick
    let accepted_before_the_heal = endpoint.accepted();
    endpoint.restore();
    for member in [false, true] {
        let verdict = tokio::time::timeout(
            StdDuration::from_secs(25),
            session_tick_within(
                &app.state,
                users["admin"],
                &recheck("admin", member),
                StdDuration::from_secs(10),
            ),
        )
        .await
        .expect("a tick on a healed network answers");
        assert_eq!(
            verdict, END,
            "member={member}: the removed admin is refused"
        );
    }
    // (VEZHA-35 PG2c-3: the tick's connection is the access adapter's, not the in-tree pool's: what was condemned and replaced is the
    // adapter's connection, seen as a new connection through the endpoint after the heal; the in-tree pool was never asked)
    assert!(
        endpoint.accepted() > accepted_before_the_heal,
        "the condemned connection was replaced by a new one"
    );
    assert_eq!(
        pool.generation(),
        first_connection,
        "the in-tree pool was not touched by the ticks"
    );
    // someone who still has access is kept by the same pool
    assert_eq!(
        session_tick_within(
            &app.state,
            users["owner"],
            &recheck("owner", false),
            StdDuration::from_secs(10)
        )
        .await,
        KEEP
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_an_outage_keeps_a_removed_members_command_line_stream_until_a_tick_can_ask_again() {
    outage_then_revocation(Kind::StreamWithCommandLines).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blackhole_cannot_hold_a_removed_members_command_line_stream_past_the_first_tick_that_can_ask()
 {
    blackhole_then_revocation(Kind::StreamWithCommandLines).await;
}

// ---------------------------------------------------------------------------
// VEZHA-215: the command-line flag of a live-telemetry stream at the tick
// ---------------------------------------------------------------------------

/// One tick of a stream with the shared command-line `flag` (true: it started with full process
/// command lines): the verdict, and the flag after it.
async fn lines_tick<W: World>(
    world: &W,
    who: Who,
    flag: &Arc<AtomicBool>,
) -> (SessionVerdict, bool) {
    let auth = world.auth(who);
    let verdict = session_tick(
        world.state(),
        auth.user_id,
        &SessionRecheck::ServerAccess {
            server_id: world.server(),
            auth,
            full_command_lines: Some(flag.clone()),
        },
    )
    .await;
    (verdict, flag.load(AtomicOrdering::SeqCst))
}

/// What the tick does to the flag of a live-telemetry stream, for every kind of caller and every
/// change of the world between two ticks: a caller who stays an Admin, an Owner, a platform
/// admin or a grant holder keeps it; one who drops below Admin keeps the STREAM (a member) but
/// loses the lines; a flag that is down never goes up (a promotion shows at the next stream); a
/// caller who loses the membership, the account or the server ends the stream, as ever. Both
/// storage paths. `(change, caller, started with full lines, verdict, flag after)`.
async fn command_line_flag_table<W: World, F: std::future::Future<Output = W>>(
    make: impl Fn() -> F,
    database: bool,
    grants_table: bool,
) {
    let mut cases: Vec<(Change, Who, bool, SessionVerdict, bool)> = vec![
        (Change::None, Who::Owner, true, KEEP, true),
        (Change::None, Who::Admin, true, KEEP, true),
        (Change::None, Who::Platform, true, KEEP, true),
        (Change::None, Who::Manager, false, KEEP, false),
        (Change::None, Who::Viewer, false, KEEP, false),
        (
            Change::SetRole(Who::Admin, "Manager"),
            Who::Admin,
            true,
            KEEP,
            false,
        ),
        (
            Change::SetRole(Who::Admin, "Viewer"),
            Who::Admin,
            true,
            KEEP,
            false,
        ),
        (
            Change::SetRole(Who::Admin, "Viewer"),
            Who::Owner,
            true,
            KEEP,
            true,
        ),
        (
            Change::SetRole(Who::Viewer, "Admin"),
            Who::Viewer,
            false,
            KEEP,
            false,
        ),
        (
            Change::SetRole(Who::Manager, "Admin"),
            Who::Manager,
            false,
            KEEP,
            false,
        ),
        (
            Change::RemoveMember(Who::Admin),
            Who::Admin,
            true,
            END,
            true,
        ),
        (
            Change::RemoveMember(Who::Viewer),
            Who::Viewer,
            false,
            END,
            false,
        ),
        (Change::DeleteServer, Who::Owner, true, END, true),
        (
            Change::MoveServerToTheOtherCluster,
            Who::Admin,
            true,
            END,
            true,
        ),
        (
            Change::MoveServerToTheOtherCluster,
            Who::Platform,
            true,
            KEEP,
            true,
        ),
    ];
    if database {
        cases.push((Change::Block(Who::Admin), Who::Admin, true, END, true));
        cases.push((Change::Delete(Who::Owner), Who::Owner, true, END, true));
    }
    if database && grants_table {
        cases.push((Change::None, Who::GrantOnly, true, KEEP, true));
        cases.push((
            Change::DeleteGrant(Who::GrantOnly),
            Who::GrantOnly,
            true,
            END,
            true,
        ));
    }
    for (change, who, started_full, verdict, flag_after) in cases {
        let world = make().await;
        world.store_the_platform_admin_flag().await;
        world.apply(change).await;
        let flag = Arc::new(AtomicBool::new(started_full));
        for tick in 1..=3 {
            assert_eq!(
                lines_tick(&world, who, &flag).await,
                (verdict, flag_after),
                "{change:?}: {who:?} (started with full lines: {started_full}) at tick {tick}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_tick_lowers_the_command_line_flag_of_a_demoted_caller_with_the_grants_table() {
    command_line_flag_table(|| DatabaseWorld::new(true), true, true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_the_tick_lowers_the_command_line_flag_of_a_demoted_caller_without_the_grants_table() {
    command_line_flag_table(|| DatabaseWorld::new(false), true, false).await;
}

/// The platform-admin flag of a stream's upgrade is a snapshot: a platform admin who is also a
/// Viewer member loses the lines (not the stream) when the stored flag goes, and one who is
/// no member at all loses the stream; a flag that is down is not raised by the flag coming back.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_platform_admin_who_lost_the_role_loses_the_command_lines_at_the_next_tick() {
    let world = DatabaseWorld::new(false).await;
    world.store_the_platform_admin_flag().await;
    let platform = world.user(Who::Platform);
    world
        .sql(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{platform}', 'Viewer')",
            world.cluster
        ))
        .await;
    let flag = Arc::new(AtomicBool::new(true));
    assert_eq!(lines_tick(&world, Who::Platform, &flag).await, (KEEP, true));
    world
        .sql(&format!(
            "UPDATE app_users SET is_admin = false WHERE id = '{platform}'"
        ))
        .await;
    assert_eq!(
        lines_tick(&world, Who::Platform, &flag).await,
        (KEEP, false),
        "a member who lost the platform role keeps the stream, not the lines"
    );
    world.store_the_platform_admin_flag().await;
    assert_eq!(
        lines_tick(&world, Who::Platform, &flag).await,
        (KEEP, false),
        "a flag that is down does not come back"
    );
    // no member row: the platform role was the only access
    world
        .sql(&format!(
            "DELETE FROM cluster_members WHERE user_id = '{platform}'; \
             UPDATE app_users SET is_admin = false WHERE id = '{platform}'"
        ))
        .await;
    let lines = Arc::new(AtomicBool::new(true));
    assert_eq!(lines_tick(&world, Who::Platform, &lines).await, (END, true));
}

/// A gate that cannot be ASKED does not lower the flag either: the status lookup passes and one
/// table of the gate is unreadable (the failing statement in the middle of a tick), the stream
/// keeps stream and lines for Admin, Owner and platform admin alike; with the table back the next
/// tick decides from the rows (a demotion lowers the flag).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_gate_whose_lookup_fails_keeps_the_command_lines_and_the_next_tick_decides() {
    let world = DatabaseWorld::new(false).await;
    world.store_the_platform_admin_flag().await;
    for table in ["cluster_members", "clusters", "servers"] {
        world
            .sql(&format!("ALTER TABLE {table} RENAME TO {table}_broken"))
            .await;
        for who in [Who::Admin, Who::Owner, Who::Platform] {
            let flag = Arc::new(AtomicBool::new(true));
            assert_eq!(
                lines_tick(&world, who, &flag).await,
                (KEEP, true),
                "{table} unreadable, {who:?}"
            );
        }
        world
            .sql(&format!("ALTER TABLE {table}_broken RENAME TO {table}"))
            .await;
    }
    world.apply(Change::SetRole(Who::Admin, "Viewer")).await;
    let flag = Arc::new(AtomicBool::new(true));
    assert_eq!(lines_tick(&world, Who::Admin, &flag).await, (KEEP, false));
}

/// The decision for a tick that cannot ask (the database is down): the stream keeps its lines as
/// it was, like every other session keeps what it has (VEZHA-96, VEZHA-139). The tick that can
/// ask again lowers the flag of the Admin who was demoted meanwhile, and the stream stays.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_tick_that_cannot_ask_keeps_the_command_lines_and_the_next_one_that_can_lowers_them() {
    let (db, client, users, cluster, _other, server) = DatabaseWorld::seed(false).await;
    let endpoint = Arc::new(FaultyPostgres::forwarding(db.url()).await);
    let app = TestApp::builder()
        .database_through(db, endpoint.url())
        .build()
        .await;
    let admin = users["admin"];
    let flag = Arc::new(AtomicBool::new(true));
    let task = tokio::spawn(session_watchdog(
        app.state.clone(),
        admin,
        SessionRecheck::ServerAccess {
            server_id: server,
            auth: AuthContext {
                user_id: admin,
                is_admin: false,
            },
            full_command_lines: Some(flag.clone()),
        },
    ));
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    // the Admin is demoted WHILE the database cannot be reached
    endpoint.cut();
    wait_until_closed(&app.state.business_db.clone()).await;
    client
        .batch_execute(&format!(
            "UPDATE cluster_members SET role = 'Viewer' WHERE cluster_id = '{cluster}' AND user_id = '{admin}'"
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
        "an outage at a tick must not end the stream"
    );
    assert!(
        flag.load(AtomicOrdering::SeqCst),
        "a tick that could not ask keeps the flag (decision of VEZHA-215 QA)"
    );

    endpoint.restore();
    let_the_watchdog_run().await;
    wait_until(
        || !flag.load(AtomicOrdering::SeqCst),
        "the tick that can ask to lower the flag of the demoted Admin",
    )
    .await;
    assert!(!task.is_finished(), "a demotion does not end the stream");
    task.abort();
}

/// Moves the clock past the 60 s re-authentication interval without waiting (the watchdog's
/// database access is real I/O: the clock is paused for the jump only).
async fn let_the_watchdog_run() {
    advance_the_clock(StdDuration::from_secs(61)).await;
}

/// Moves the clock forward by `by` without waiting (paused for the jump only, the I/O of the
/// watchdog is real).
async fn advance_the_clock(by: StdDuration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    // 30 s of polling (it returns at once when the condition holds): the work waited for is a tick of
    // database round trips, whose time depends on the load of the host (VEZHA-37 TL review)
    for _ in 0..3000 {
        if condition() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A tick of the sessions that the database ANSWERS (VEZHA-37 TL review): the jump of the clock,
/// then a wait for the tick to have really run through `endpoint` instead of a fixed 500 ms. A test
/// that cuts the database again right after the tick needs the answer to have been had first: on a
/// loaded host (Postgres on one CPU, a CPU burner next to it) the reconnect of the pool and the round
/// trips of six sessions took longer than 500 ms, the next `cut` then landed inside the tick, the
/// tick counted as unanswered and the "a tick that is answered resets the count" premise of the test
/// was false (a failure on the pre-split tree too). Progress-based: it waits until the endpoint has
/// relayed at least one answered statement (two chunks; the six sessions share the pool, their
/// statements may travel in the same chunk, so the count of sessions is not asked for) since the
/// jump, and then until nothing has been relayed for [`ANSWERED_TICK_QUIET`]; it fails when that
/// does not happen within 60 s.
async fn answered_tick(endpoint: &FaultyPostgres) {
    let before = endpoint.relayed();
    let_the_watchdog_run().await;
    let started = Instant::now();
    let mut last = endpoint.relayed();
    let mut last_change = Instant::now();
    loop {
        tokio::time::sleep(StdDuration::from_millis(20)).await;
        let now = endpoint.relayed();
        if now != last {
            last = now;
            last_change = Instant::now();
        }
        if last >= before + 2 && last_change.elapsed() >= ANSWERED_TICK_QUIET {
            return;
        }
        assert!(
            started.elapsed() < StdDuration::from_secs(60),
            "the tick was not answered through the endpoint within 60 s: {} chunks relayed since the jump, at least 2 expected",
            last - before
        );
    }
}

/// How long the endpoint must have relayed nothing for an answered tick to count as over.
const ANSWERED_TICK_QUIET: StdDuration = StdDuration::from_millis(400);

async fn wait_until_closed(pool: &PgPool) {
    for _ in 0..500 {
        if pool.all_connections_closed() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    panic!("the pool's connection did not close");
}
