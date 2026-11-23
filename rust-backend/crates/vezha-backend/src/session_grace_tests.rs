//! The bound on the unanswered ticks of the session watchdog (VEZHA-214).
//!
//! A tick that cannot ask the database (the status cannot be read, the gate's lookup fails, the
//! bound of the tick runs out) keeps the session, as since VEZHA-96. Without a bound a user
//! revoked while the process holding the session cannot reach the database kept it for the whole
//! outage. The watchdog now counts the CONSECUTIVE unanswered ticks of a session and ends the
//! session of a non-administrator at `SESSION_UNANSWERED_TICK_LIMIT` (5 by default, an OWNER
//! decision: the conservative default is documented in `main.rs`); an answered tick resets the
//! count and administrators are exempt, from what the session already holds.
//!
//! The plain tier here (no server, a fake database, every `cargo test`): the counting rule as a
//! table, the setting and its start-time bounds, who is an administrator, and the real watchdog
//! on a cut database. The database tier (reset by an answered tick, the whole cast of sessions
//! against the real Postgres) is in `ws_session_recheck_tests`.

use super::auth_db_outage_tests::capture_warnings;
use super::db_fault_harness::FaultyPostgres;
use super::http_harness::TestApp;
use super::*;

const KEEP: SessionVerdict = SessionVerdict::Keep;
const END: SessionVerdict = SessionVerdict::End;
const ANSWERED: TickOutcome = TickOutcome {
    verdict: SessionVerdict::Keep,
    answered: true,
    admin_withdrawn: None,
};
const UNANSWERED: TickOutcome = TickOutcome {
    verdict: SessionVerdict::Keep,
    answered: false,
    admin_withdrawn: None,
};

/// The counting rule: consecutive unanswered ticks, reset by an answered one, ended at the limit
/// for a non-administrator only, `0` = no bound, a verdict of an answered tick is passed through.
#[test]
fn unanswered_ticks_are_counted_in_a_row_and_end_a_non_admin_at_the_limit() {
    let mut ticks = UnansweredTicks::default();
    for _ in 0..4 {
        assert_eq!(ticks.after_tick(UNANSWERED, 5, false), KEEP);
    }
    assert_eq!(ticks.count, 4);
    assert_eq!(
        ticks.after_tick(UNANSWERED, 5, false),
        END,
        "the 5th ends it"
    );
    assert_eq!(
        ticks.after_tick(UNANSWERED, 5, false),
        END,
        "and stays ended"
    );

    // an answered tick resets the count: 4 + answered + 4 never reaches 5
    let mut ticks = UnansweredTicks::default();
    for _ in 0..4 {
        assert_eq!(ticks.after_tick(UNANSWERED, 5, false), KEEP);
    }
    assert_eq!(ticks.after_tick(ANSWERED, 5, false), KEEP);
    assert_eq!(ticks.count, 0, "an answer resets");
    for _ in 0..4 {
        assert_eq!(ticks.after_tick(UNANSWERED, 5, false), KEEP);
    }
    assert_eq!(ticks.after_tick(UNANSWERED, 5, false), END);

    // an administrator is never ended by the count, however long it is
    let mut ticks = UnansweredTicks::default();
    for _ in 0..1000 {
        assert_eq!(ticks.after_tick(UNANSWERED, 5, true), KEEP);
    }

    // 0 = no bound (the behaviour before VEZHA-214)
    let mut ticks = UnansweredTicks::default();
    for _ in 0..1000 {
        assert_eq!(ticks.after_tick(UNANSWERED, 0, false), KEEP);
    }

    // the limit of 1 ends at the first unanswered tick
    let mut ticks = UnansweredTicks::default();
    assert_eq!(ticks.after_tick(UNANSWERED, 1, false), END);

    // what an answered tick decided is passed through, for everybody, count or no count
    let ended = TickOutcome {
        verdict: SessionVerdict::End,
        answered: true,
        admin_withdrawn: None,
    };
    for admin in [false, true] {
        assert_eq!(UnansweredTicks::default().after_tick(ended, 5, admin), END);
        assert_eq!(
            UnansweredTicks::default().after_tick(ANSWERED, 5, admin),
            KEEP
        );
    }
}

/// The setting: unset or blank is the default (5), a whole number from 0 to 1440 is taken as it
/// is (surrounding blanks allowed), everything else stops the start-up.
#[test]
fn the_limit_setting_is_bounds_checked_at_start() {
    assert_eq!(DEFAULT_SESSION_UNANSWERED_TICK_LIMIT, 5);
    assert_eq!(parse_session_unanswered_tick_limit(None), Ok(5));
    assert_eq!(parse_session_unanswered_tick_limit(Some("")), Ok(5));
    assert_eq!(parse_session_unanswered_tick_limit(Some("   ")), Ok(5));
    assert_eq!(parse_session_unanswered_tick_limit(Some("0")), Ok(0));
    assert_eq!(parse_session_unanswered_tick_limit(Some(" 12 ")), Ok(12));
    assert_eq!(parse_session_unanswered_tick_limit(Some("1440")), Ok(1440));
    for bad in [
        "1441",
        "100000",
        "-1",
        "five",
        "1.5",
        "5 ticks",
        "99999999999",
    ] {
        let err = parse_session_unanswered_tick_limit(Some(bad)).expect_err(bad);
        assert!(
            err.contains("SESSION_UNANSWERED_TICK_LIMIT") && err.contains("1440"),
            "the message names the setting and its range: {err}"
        );
    }
}

fn config_with(pairs: &[(&'static str, &'static str)]) -> anyhow::Result<AppConfig> {
    let mut all: Vec<(&'static str, &'static str)> = vec![
        ("OIDC_ISSUER_URL", "http://idp.test/realms/vz/"),
        ("OIDC_CLIENT_ID", "vezha"),
        ("KEYCLOAK_ADMIN", "admin"),
    ];
    all.extend_from_slice(pairs);
    let map: HashMap<&'static str, &'static str> = all.into_iter().collect();
    AppConfig::from_lookup(&move |key: &str| map.get(key).map(|v| (*v).to_string()))
}

/// The configuration carries the setting into the state's field, and a bad value stops the start.
#[test]
fn the_configuration_reads_the_setting_and_refuses_a_bad_one() {
    assert_eq!(config_with(&[]).unwrap().session_unanswered_tick_limit, 5);
    assert_eq!(
        config_with(&[("SESSION_UNANSWERED_TICK_LIMIT", "12")])
            .unwrap()
            .session_unanswered_tick_limit,
        12
    );
    assert_eq!(
        config_with(&[("SESSION_UNANSWERED_TICK_LIMIT", "0")])
            .unwrap()
            .session_unanswered_tick_limit,
        0
    );
    let err = config_with(&[("SESSION_UNANSWERED_TICK_LIMIT", "1441")])
        .err()
        .expect("out of range: the start-up fails");
    assert!(
        err.to_string().contains("SESSION_UNANSWERED_TICK_LIMIT"),
        "{err}"
    );
}

/// Who is an administrator, from the session alone (no query): the dashboard socket, every
/// tunnel, a platform admin's stream and a stream that shows full command lines (and no longer
/// one that dropped to redacted lines); not a Manager's or a Viewer's stream.
#[test]
fn only_administrators_sessions_are_exempt() {
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let member = AuthContext {
        user_id: user,
        is_admin: false,
    };
    let platform = AuthContext {
        user_id: user,
        is_admin: true,
    };
    let stream = |auth: &AuthContext, flag: Option<bool>| SessionRecheck::ServerAccess {
        server_id: server,
        auth: auth.clone(),
        full_command_lines: flag.map(|f| Arc::new(AtomicBool::new(f))),
    };
    assert!(SessionRecheck::PlatformAdmin.holds_admin_authority(false));
    for auth in [&member, &platform] {
        assert!(
            SessionRecheck::RemoteControl {
                server_id: server,
                auth: auth.clone()
            }
            .holds_admin_authority(false),
            "a tunnel passed the Admin gate"
        );
    }
    assert!(stream(&platform, None).holds_admin_authority(false));
    assert!(stream(&platform, Some(false)).holds_admin_authority(false));
    assert!(
        stream(&member, Some(true)).holds_admin_authority(false),
        "full command lines"
    );
    assert!(
        !stream(&member, Some(false)).holds_admin_authority(false),
        "redacted lines"
    );
    assert!(
        !stream(&member, None).holds_admin_authority(false),
        "a plain member"
    );
    // the flag is read at every tick: a demotion that clears it ends the exemption
    let flag = Arc::new(AtomicBool::new(true));
    let live = SessionRecheck::ServerAccess {
        server_id: server,
        auth: member,
        full_command_lines: Some(flag.clone()),
    };
    assert!(live.holds_admin_authority(false));
    flag.store(false, AtomicOrdering::SeqCst);
    assert!(!live.holds_admin_authority(false));
}

/// The jump of the clock that lets one watchdog tick run (the interval is 60 s; paused for the
/// jump only, the database access is real I/O), as in the other watchdog suites.
async fn tick() {
    tokio::time::pause();
    tokio::time::advance(StdDuration::from_secs(61)).await;
    tokio::time::resume();
    tokio::time::sleep(StdDuration::from_millis(300)).await;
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

/// The real watchdog against a database that is cut (every tick is unanswered: 503): the session
/// of a plain member (a stream, not an administrator's) ends at the limit's tick, with a log line
/// that names the setting and the user and not before; the sessions of administrators (the
/// dashboard socket, a tunnel, a platform admin's stream, a stream with full command lines)
/// are still open well past it.
#[tokio::test]
async fn a_cut_database_ends_a_members_session_at_the_limit_and_leaves_the_admins() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "grace-test").await.unwrap();
    let mut state = (*TestApp::in_memory().await.state).clone();
    state.business_db = Some(pool.clone());
    state.session_unanswered_tick_limit = 3;
    let state = Arc::new(state);
    let (user, server) = (Uuid::new_v4(), Uuid::new_v4());
    let member = AuthContext {
        user_id: user,
        is_admin: false,
    };
    let platform = AuthContext {
        user_id: user,
        is_admin: true,
    };
    let (log, _guard) = capture_warnings();
    let spawn_stream =
        |recheck: SessionRecheck| tokio::spawn(session_watchdog(state.clone(), user, recheck));
    let plain_member = spawn_stream(SessionRecheck::ServerAccess {
        server_id: server,
        auth: member.clone(),
        full_command_lines: None,
    });
    let exempt = vec![
        (
            "dashboard",
            tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                user,
                SessionRecheck::PlatformAdmin,
                std::future::pending::<()>(),
            )),
        ),
        (
            "tunnel",
            tokio::spawn(run_ws_with_session_watchdog(
                state.clone(),
                user,
                SessionRecheck::RemoteControl {
                    server_id: server,
                    auth: member.clone(),
                },
                std::future::pending::<()>(),
            )),
        ),
        (
            "platform stream",
            spawn_stream(SessionRecheck::ServerAccess {
                server_id: server,
                auth: platform,
                full_command_lines: None,
            }),
        ),
        (
            "full command lines stream",
            spawn_stream(SessionRecheck::ServerAccess {
                server_id: server,
                auth: member,
                full_command_lines: Some(Arc::new(AtomicBool::new(true))),
            }),
        ),
    ];
    // let every watchdog create its interval before the clock moves
    tokio::time::sleep(StdDuration::from_millis(100)).await;

    fake.cut();
    wait_until_closed(&pool).await;
    for n in 1..=2 {
        tick().await;
        assert!(!plain_member.is_finished(), "tick {n} of 3: kept");
    }
    tick().await;
    assert!(
        plain_member.is_finished(),
        "the 3rd unanswered tick in a row ends a plain member's session"
    );
    let log = log.text();
    assert!(
        log.contains("WARN")
            && log.contains("SESSION_UNANSWERED_TICK_LIMIT")
            && log.contains(&user.to_string())
            && log.contains("unanswered_ticks=3"),
        "the end is logged with the setting and the count: {log}"
    );

    for _ in 0..4 {
        tick().await;
    }
    for (name, task) in &exempt {
        assert!(
            !task.is_finished(),
            "{name}: an administrator's session is exempt"
        );
    }
    for (_, task) in exempt {
        task.abort();
    }
}

/// BERSERK stage 2, round 2 (VEZHA-55): the watchdog in the in-memory mode (no business database)
/// for a user the store does not hold. The watchdog's read says "no row" for such a user (the
/// request path turns the same answer into the fixed 503, see `auth_db_outage_tests`), and a tick
/// decides from there: no platform authority, so a platform-admin session ends at the first tick
/// and a server session is left to the server gate, which refuses a user with no access. (The
/// round-1 owing note said "503, kept until the unanswered-tick limit": that was the request
/// path; the watchdog does NOT take an unknown user for an outage.) A user the store holds with
/// the flag is kept, which is what the mutation "an unknown user is an administrator" breaks.
#[tokio::test]
async fn in_memory_a_user_the_store_does_not_hold_has_no_authority_at_the_watchdog() {
    let state = TestApp::in_memory().await.state;
    assert!(state.business_db.is_none());
    let unknown = Uuid::new_v4();
    let tick_of = |user: Uuid, recheck: SessionRecheck| {
        let state = state.clone();
        async move { session_tick_outcome_within(&state, user, &recheck, SESSION_TICK_TIMEOUT).await }
    };

    let outcome = tick_of(unknown, SessionRecheck::PlatformAdmin).await;
    assert!(
        outcome.answered,
        "the store answered: there is no such user"
    );
    assert_eq!(outcome.verdict, END, "no row, no platform authority");

    // a session captured with the flag, for a server the store does not hold: the flag is no
    // longer stored (no row), the gate is asked as a non-admin and refuses
    let session = SessionRecheck::ServerAccess {
        server_id: Uuid::new_v4(),
        auth: AuthContext {
            user_id: unknown,
            is_admin: true,
        },
        full_command_lines: None,
    };
    let outcome = tick_of(unknown, session).await;
    assert!(outcome.answered);
    assert_eq!(
        outcome.verdict, END,
        "an unknown user keeps no server access"
    );
    assert_eq!(
        outcome.admin_withdrawn,
        Some(true),
        "and the flag it was captured with is withdrawn"
    );

    // the real watchdog ends such a session at its first tick
    let task = tokio::spawn(session_watchdog(
        state.clone(),
        unknown,
        SessionRecheck::PlatformAdmin,
    ));
    tokio::time::sleep(StdDuration::from_millis(100)).await;
    tick().await;
    assert!(task.is_finished(), "the first tick ends it");

    // the same tick for a stored administrator keeps the session
    let admin = crate::auth_db_outage_tests::memory_user(false, false, false, true);
    let admin_id = admin.id;
    state.store.write().await.users.insert(admin_id, admin);
    let outcome = tick_of(admin_id, SessionRecheck::PlatformAdmin).await;
    assert!(outcome.answered);
    assert_eq!(outcome.verdict, KEEP, "a stored administrator is kept");
}

/// A limit of 0 is "no bound": the same cut database, many ticks, the plain member's session is
/// still open (the behaviour before VEZHA-214, what an owner who does not want the bound sets).
#[tokio::test]
async fn a_limit_of_zero_keeps_the_session_for_the_whole_outage() {
    let fake = FaultyPostgres::answering_every_query_with_an_error().await;
    let pool = PgPool::new(fake.url(), "grace-test").await.unwrap();
    let mut state = (*TestApp::in_memory().await.state).clone();
    state.business_db = Some(pool.clone());
    state.session_unanswered_tick_limit = 0;
    let state = Arc::new(state);
    let user = Uuid::new_v4();
    let task = tokio::spawn(session_watchdog(
        state,
        user,
        SessionRecheck::ServerAccess {
            server_id: Uuid::new_v4(),
            auth: AuthContext {
                user_id: user,
                is_admin: false,
            },
            full_command_lines: None,
        },
    ));
    tokio::time::sleep(StdDuration::from_millis(100)).await;
    fake.cut();
    wait_until_closed(&pool).await;
    for _ in 0..8 {
        tick().await;
    }
    assert!(
        !task.is_finished(),
        "no bound: the session outlives the outage"
    );
    task.abort();
}
