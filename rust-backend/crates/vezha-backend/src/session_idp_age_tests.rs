//! The two new bounds of an open WebSocket / SSE session (VEZHA-22 fix batch, finding E):
//!
//! * the identity provider is asked every tick whether the ACCOUNT is still enabled
//!   (`idp_standing`): disabled or deleted there ends the session within one interval, every kind
//!   of session; an identity provider that cannot answer keeps it (fail OPEN) and never counts toward
//!   `SESSION_UNANSWERED_TICK_LIMIT`;
//! * a remote-control session (terminal, VNC, docker exec) has a maximum age,
//!   `WS_MAX_SESSION_SECS` (default 8 h, 0 = off); the dashboard and the SSE streams have none;
//! * the access token's expiry is NOT a bound (owner decision, pinned below).
//!
//! Database tier since VEZHA-33 F1 (the world is seeded in a disposable Postgres; the in-memory
//! world it used to be is gone): the real watchdog on a clock that is paused for each jump only
//! (the identity-provider stub and the database are real I/O), a fake identity provider that
//! answers per user.

use std::time::Duration as StdDuration;

use uuid::Uuid;

use crate::http_harness::TestApp;
use crate::idp_standing::{ACCOUNT_TTL, IdpAccount, IdpStanding};
use crate::oidc_stub::{AdminHoldPoint, AdminMode, IdpUser, OidcStub};
use crate::pg_test_harness::TestDb;
use crate::*;

struct World {
    app: TestApp,
    owner: Uuid,
    manager: Uuid,
    platform: Uuid,
    server: Uuid,
}

impl World {
    async fn new(config: &[(&str, &str)]) -> World {
        let db = TestDb::create().await.expect("a test database");
        let (owner, manager, platform) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
        {
            let client = connect_postgres(db.url(), "idp-age-seed")
                .await
                .expect("connect to the test database");
            for (id, name, admin) in [
                (owner, "owner", false),
                (manager, "manager", false),
                (platform, "platform", true),
            ] {
                client
                    .batch_execute(&format!(
                        "INSERT INTO app_users (id, email, password, name, is_admin) \
                         VALUES ('{id}', '{name}@idp.test', 'x', '{name}', {admin})"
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
                     INSERT INTO cluster_members (cluster_id, user_id, role) \
                       VALUES ('{cluster}', '{manager}', 'Manager')",
                    // a licence in force: the remote-control sessions need one since VEZHA-146
                    licence = Uuid::new_v4(),
                ))
                .await
                .unwrap();
        }
        let mut builder = TestApp::builder().database(db);
        for (key, value) in config {
            builder = builder.config_value(key, value);
        }
        let app = builder.build().await;
        World {
            app,
            owner,
            manager,
            platform,
            server,
        }
    }

    fn auth(&self, user: Uuid, is_admin: bool) -> AuthContext {
        AuthContext {
            user_id: user,
            is_admin,
        }
    }

    /// The five kinds of session of the watchdog, each held by a user who passes its gate.
    fn sessions(&self) -> Vec<(&'static str, Uuid, SessionRecheck)> {
        vec![
            (
                "terminal / vnc / docker exec",
                self.owner,
                SessionRecheck::RemoteControl {
                    server_id: self.server,
                    auth: self.auth(self.owner, false),
                },
            ),
            (
                "historical metrics stream",
                self.owner,
                SessionRecheck::AdminHistory {
                    server_id: self.server,
                    auth: self.auth(self.owner, false),
                },
            ),
            (
                "live telemetry stream",
                self.manager,
                SessionRecheck::ServerAccess {
                    server_id: self.server,
                    auth: self.auth(self.manager, false),
                    full_command_lines: None,
                },
            ),
            ("dashboard", self.platform, SessionRecheck::PlatformAdmin),
        ]
    }

    fn spawn(
        &self,
        user: Uuid,
        recheck: SessionRecheck,
    ) -> tokio::task::JoinHandle<crate::abuse_limits::SessionEnd> {
        tokio::spawn(session_watchdog(self.app.state.clone(), user, recheck))
    }
}

/// Moves the clock forward by `by` without waiting (paused for the jump only; the I/O of the
/// watchdog and of the stub is real).
async fn advance(by: StdDuration) {
    // VEZHA-22 TL notes finding 2: let every watchdog that was just spawned get through its
    // IMMEDIATE first tick and register its timers BEFORE the clock is paused. That tick is a timer
    // of the real clock (it needs a millisecond to pass and one turn of the time driver), so a few
    // yields are not enough: a watchdog that had not got past it registered its age and its next
    // tick only after the jump, relative to the moved clock, and the first jump after a spawn was
    // not honoured (the age tests waited 28 s, 43 s and 60 s of real time). Real sleeps let the
    // driver turn; the timers of the watchdog are then relative to the unmoved clock.
    for _ in 0..3 {
        tokio::time::sleep(StdDuration::from_millis(3)).await;
    }
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

async fn finished_within_a_second(
    task: &tokio::task::JoinHandle<crate::abuse_limits::SessionEnd>,
) -> bool {
    // (real time: up to a minute. The ticks of a clock jump are real I/O against the stub, and a
    // loaded machine, 24 busy loops beside the suite, makes each of them slow; a session that does
    // end does so as soon as its tick is through, a session that must not end is asserted after a
    // fixed settle, so this bound costs nothing when the code is right)
    for _ in 0..12_000 {
        if task.is_finished() {
            return true;
        }
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    task.is_finished()
}

/// Lets the ticks that the last jump made due run to completion (they are real I/O).
async fn settle() {
    for _ in 0..40 {
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------------
// the identity provider's view of the account
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_account_disabled_at_the_identity_provider_ends_every_kind_of_session_at_the_next_tick()
{
    for status in [IdpUser::Disabled, IdpUser::Missing] {
        let world = World::new(&[]).await;
        let mut tasks = Vec::new();
        for (name, user, recheck) in world.sessions() {
            world.app.stub.set_idp_user(user, IdpUser::Enabled);
            tasks.push((name, user, world.spawn(user, recheck)));
        }
        // an enabled account keeps every session for several ticks
        for _ in 0..3 {
            advance(StdDuration::from_secs(61)).await;
            settle().await;
        }
        for (name, _, task) in &tasks {
            assert!(
                !task.is_finished(),
                "{name}: ended while the account was enabled"
            );
        }
        // the identity provider disables (or deletes) every account; the cache of a lookup lives
        // 30 s, shorter than a tick, so the very next tick asks again
        for (_, user, _) in &tasks {
            world.app.stub.set_idp_user(*user, status);
        }
        advance(StdDuration::from_secs(61)).await;
        for (name, _, task) in &tasks {
            assert!(
                finished_within_a_second(task).await,
                "{name}: still open after the account was {status:?} at the identity provider"
            );
        }
    }
}

/// An identity provider that cannot answer keeps every session, for more ticks than the
/// unanswered-tick limit allows (5 by default): that limit is about OUR database.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_identity_provider_that_cannot_answer_keeps_the_session_and_does_not_count_as_unanswered()
 {
    for failure in [
        "token refused",
        "user lookup fails",
        "user lookup 401",
        "user lookup 403",
        "unreachable",
        "no enabled field",
        "realm answers 404 for every user",
    ] {
        let world = World::new(&[]).await;
        let manager = world.manager;
        world.app.stub.set_idp_user(manager, IdpUser::Enabled);
        match failure {
            "token refused" => world.app.stub.set_admin_mode(AdminMode::TokenStatus(500)),
            "user lookup fails" => world.app.stub.set_admin_mode(AdminMode::UsersStatus(500)),
            "user lookup 401" => world.app.stub.set_admin_mode(AdminMode::UsersStatus(401)),
            "user lookup 403" => world.app.stub.set_admin_mode(AdminMode::UsersStatus(403)),
            "unreachable" => world.app.stub.drop_connections(),
            // a wrong realm name: Keycloak answers 404 for every user id (VEZHA-22 TL notes 4)
            "realm answers 404 for every user" => {
                world.app.stub.set_idp_user(manager, IdpUser::Missing)
            }
            _ => world
                .app
                .stub
                .set_idp_user(manager, IdpUser::NoEnabledField),
        }
        // a non-administrator's membership stream: the kind the unanswered-tick limit applies to
        let (_, _, recheck) = world.sessions().remove(2);
        let task = world.spawn(manager, recheck);
        for _ in 0..8 {
            advance(StdDuration::from_secs(61)).await;
            settle().await;
        }
        assert!(
            !task.is_finished(),
            "{failure}: a session was ended by an identity provider that gave no answer"
        );
        task.abort();
    }
}

/// A lookup that never answers is given up on after its bound, the session is kept.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_lookup_that_never_answers_is_given_up_on_and_keeps_the_session() {
    let world = World::new(&[]).await;
    let hold = world.app.stub.hold_admin_call(AdminHoldPoint::User);
    world.app.stub.set_idp_user(world.owner, IdpUser::Disabled);
    let (_, _, recheck) = world.sessions().remove(0);
    let task = world.spawn(world.owner, recheck);
    advance(StdDuration::from_secs(61)).await;
    hold.reached().await;
    // past the lookup bound with the answer still held back: kept
    advance(crate::idp_standing::LOOKUP_TIMEOUT + StdDuration::from_secs(1)).await;
    settle().await;
    assert!(
        !task.is_finished(),
        "a lookup that never answered ended the session"
    );
    // released and asked again at the next tick: the disabled account ends it
    hold.release();
    advance(StdDuration::from_secs(61)).await;
    assert!(finished_within_a_second(&task).await);
}

/// A session that OUR database already ends does not cost a lookup, and several sessions of one user
/// share one lookup per tick (and one admin token).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_lookup_per_user_per_tick_and_none_for_a_session_the_database_ended() {
    let world = World::new(&[]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    world.app.stub.set_idp_user(world.manager, IdpUser::Enabled);
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let (_, _, recheck) = world.sessions().remove(0);
        tasks.push(world.spawn(world.owner, recheck));
    }
    // the manager's TUNNEL is below the Admin gate: ended by the first tick, by our database
    let below_gate = world.spawn(
        world.manager,
        SessionRecheck::RemoteControl {
            server_id: world.server,
            auth: world.auth(world.manager, false),
        },
    );
    advance(StdDuration::from_secs(61)).await;
    assert!(finished_within_a_second(&below_gate).await);
    // a POLLED wait for the first lookup, then the settle (VEZHA-37 TL review): the tick of five sessions
    // is database round trips before it reaches the stub, and a fixed settle of 200 ms was too short on
    // a loaded host (Postgres on half a CPU: "five sessions of one user: one lookup: []")
    wait_for_gets(&world.app.stub, world.owner, 1).await;
    settle().await;
    let calls = world.app.stub.admin_calls();
    let gets = |user: Uuid| {
        calls
            .iter()
            .filter(|c| c.method == "GET" && c.path.ends_with(&format!("/users/{user}")))
            .count()
    };
    assert_eq!(
        gets(world.owner),
        1,
        "five sessions of one user: one lookup: {calls:?}"
    );
    assert_eq!(
        gets(world.manager),
        0,
        "the database ended that session: no lookup"
    );
    let tokens = calls.iter().filter(|c| c.method == "POST").count();
    assert_eq!(tokens, 1, "one admin token for the tick: {calls:?}");
    for task in tasks {
        task.abort();
    }
}

/// The identity-provider lookups of `user` the stub has seen so far.
fn gets_of(stub: &OidcStub, user: Uuid) -> usize {
    stub.admin_calls()
        .iter()
        .filter(|c| c.method == "GET" && c.path.ends_with(&format!("/users/{user}")))
        .count()
}

/// Waits (real time, up to a minute, normally milliseconds) until the stub has seen `n` lookups of
/// `user`: the tick of a jump is real I/O.
async fn wait_for_gets(stub: &OidcStub, user: Uuid, n: usize) {
    for _ in 0..12_000 {
        if gets_of(stub, user) >= n {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    panic!(
        "the stub saw {} lookups of {user}, wanted {n}",
        gets_of(stub, user)
    );
}

// ---------------------------------------------------------------------------
// the cache is a burst guard, not a stale answer at the tick (VEZHA-22 TL notes finding 3)
// ---------------------------------------------------------------------------

/// With a 30 s cache shared per user, the second session of a user ticked inside the cache window
/// of the first one's lookup, read an answer up to 30 s old, and an account disabled just after that
/// lookup ended that session about 90 s later. Now the lookups of one user are at least 10 s apart
/// and no tick reads an answer older than that: session A looks the account up at 60 s (enabled),
/// the account is disabled, and session B, which ticks at 89 s (29 s later, past the 10 s of the
/// cache), is ended at that tick, not one tick later.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_second_session_of_a_user_does_not_read_an_answer_older_than_the_minimum_interval() {
    let world = World::new(&[]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    let remote = |world: &World| SessionRecheck::RemoteControl {
        server_id: world.server,
        auth: world.auth(world.owner, false),
    };
    let a = world.spawn(world.owner, remote(&world));
    advance(StdDuration::from_secs(29)).await;
    let b = world.spawn(world.owner, remote(&world));
    // t = 60 s: A ticks and looks the account up (enabled)
    advance(StdDuration::from_secs(31)).await;
    wait_for_gets(&world.app.stub, world.owner, 1).await;
    settle().await;
    assert!(!a.is_finished() && !b.is_finished());
    // the account is disabled right after that lookup
    world.app.stub.set_idp_user(world.owner, IdpUser::Disabled);
    // t = 89 s: B ticks (A does not tick until 120 s); the answer of 29 s ago is not reused
    advance(StdDuration::from_secs(29)).await;
    assert!(
        finished_within_a_second(&b).await,
        "B read the stale answer of A's lookup and kept a disabled account's session"
    );
    assert_eq!(b.await.unwrap(), crate::abuse_limits::SessionEnd::Withdrawn);
    assert!(!a.is_finished(), "A had not ticked yet");
    assert_eq!(gets_of(&world.app.stub, world.owner), 2);
    a.abort();
}

/// The cache is still a guard against a burst: lookups of one user at least
/// [`ACCOUNT_TTL`] apart, an answer is reused inside it, and none is older than it once it is over.
#[tokio::test]
async fn the_lookups_of_one_user_are_at_least_ten_seconds_apart_and_no_answer_outlives_that() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    let user = Uuid::new_v4();
    stub.set_idp_user(user, IdpUser::Enabled);
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Active);
    assert_eq!(gets_of(&stub, user), 1);
    stub.set_idp_user(user, IdpUser::Disabled);
    // 9 s later (inside the interval): the answer is reused, nothing is asked
    advance(StdDuration::from_secs(9)).await;
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Active);
    assert_eq!(gets_of(&stub, user), 1, "asked again inside the interval");
    // 11 s after the lookup: asked again, and the change shows
    advance(StdDuration::from_secs(2)).await;
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Disabled);
    assert_eq!(gets_of(&stub, user), 2);
    assert_eq!(ACCOUNT_TTL, StdDuration::from_secs(10));
}

// ---------------------------------------------------------------------------
// a 404 is not always a deleted user (VEZHA-22 TL notes finding 4)
// ---------------------------------------------------------------------------

/// A wrong realm name answers 404 for EVERY user id. Nothing was looked up successfully: no session
/// is ended, and the ERROR line is written once for the whole burst.
#[tokio::test]
async fn a_realm_that_answers_404_for_every_user_ends_no_session_and_says_so_once() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    for _ in 0..8 {
        let user = Uuid::new_v4();
        stub.set_idp_user(user, IdpUser::Missing);
        let account = standing.account(&oidc, user).await;
        assert_eq!(account, IdpAccount::Unknown, "a 404 storm ended a session");
        assert!(!account.withdraws());
    }
    assert_eq!(
        standing.misconfiguration_errors(),
        1,
        "one ERROR line for the burst, not one per lookup"
    );
}

/// One deleted user among healthy ones IS gone (the realm answers for the others); a storm that
/// outnumbers the healthy answers is read as a misconfiguration; once the realm answers for users
/// again (and the storm has left the window) a deleted user is gone again.
#[tokio::test]
async fn a_deleted_user_among_healthy_ones_is_gone_and_a_majority_of_404s_is_not() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    let healthy = |stub: &OidcStub| {
        let user = Uuid::new_v4();
        stub.set_idp_user(user, IdpUser::Enabled);
        user
    };
    let missing = |stub: &OidcStub| {
        let user = Uuid::new_v4();
        stub.set_idp_user(user, IdpUser::Missing);
        user
    };
    for _ in 0..4 {
        let user = healthy(&stub);
        assert_eq!(standing.account(&oidc, user).await, IdpAccount::Active);
    }
    // 4 answers of 200, then 404s: Gone while the 404s are at most half of the answers (1/5 ... 4/8)
    for n in 1..=4 {
        let user = missing(&stub);
        assert_eq!(
            standing.account(&oidc, user).await,
            IdpAccount::Gone,
            "404 number {n} of the realm that answers for others"
        );
    }
    assert_eq!(standing.misconfiguration_errors(), 0);
    // the fifth 404 makes them the majority (5 of 9): a misconfiguration, fail open
    let user = missing(&stub);
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Unknown);
    assert_eq!(standing.misconfiguration_errors(), 1);
    // the storm leaves the window; healthy lookups resume; a deleted user is gone again
    advance(crate::idp_standing::ANSWER_WINDOW + StdDuration::from_secs(1)).await;
    for _ in 0..3 {
        let user = healthy(&stub);
        assert_eq!(standing.account(&oidc, user).await, IdpAccount::Active);
    }
    let user = missing(&stub);
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Gone);
}

// ---------------------------------------------------------------------------
// the maximum age
// ---------------------------------------------------------------------------

/// Lets every task that is ready run (no clock, no I/O): the maximum age needs nothing else once
/// the clock has moved, so a test of it does not wait for real time.
async fn run_ready_tasks() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// VEZHA-22 fix batch 2 (flaky test): this test and `the_maximum_age_does_not_wait_for_the_next_tick`
/// used to wait up to 60 s of REAL time for a session that a loaded host had not got to yet,
/// because the age was only looked at between the ticks, and a tick is real I/O (the database
/// gate, the identity-provider stub). The watchdog now races the age against the whole tick
/// (`biased`: the age wins), and these tests use an age shorter than the first tick (45 s < 60 s)
/// on the paused clock: no tick, no I/O, and nothing left to be slow. The jump is the only thing
/// that moves time.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_remote_control_session_ends_at_its_maximum_age_and_the_other_kinds_do_not() {
    let world = World::new(&[("WS_MAX_SESSION_SECS", "45")]).await;
    for (_, user, _) in world.sessions() {
        world.app.stub.set_idp_user(user, IdpUser::Enabled);
    }
    let mut tasks = Vec::new();
    for (name, user, recheck) in world.sessions() {
        let remote = matches!(recheck, SessionRecheck::RemoteControl { .. });
        tasks.push((name, remote, world.spawn(user, recheck)));
    }
    advance(StdDuration::from_secs(44)).await;
    run_ready_tasks().await;
    for (name, _, task) in &tasks {
        assert!(!task.is_finished(), "{name}: ended before the maximum age");
    }
    advance(StdDuration::from_secs(2)).await;
    run_ready_tasks().await;
    for (name, remote, task) in &tasks {
        if *remote {
            assert!(
                finished_within_a_second(task).await,
                "{name}: outlived its age"
            );
        }
    }
    for (name, remote, task) in &tasks {
        assert_eq!(
            task.is_finished(),
            *remote,
            "{name}: only the remote-control session has a maximum age"
        );
    }
    // the session says WHY it ended (the handler tells the browser and marks the close row)
    for (_, remote, task) in tasks {
        if remote {
            assert_eq!(task.await.unwrap(), crate::abuse_limits::SessionEnd::MaxAge);
        } else {
            task.abort();
        }
    }
}

/// The others go on far past that age: five minutes, five ticks (the ticks are real I/O, so this
/// part only settles for a moment and asserts that nothing ended).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_other_kinds_of_session_go_on_far_past_the_age_of_a_tunnel() {
    let world = World::new(&[("WS_MAX_SESSION_SECS", "45")]).await;
    for (_, user, _) in world.sessions() {
        world.app.stub.set_idp_user(user, IdpUser::Enabled);
    }
    let mut tasks = Vec::new();
    for (name, user, recheck) in world.sessions() {
        if !matches!(recheck, SessionRecheck::RemoteControl { .. }) {
            tasks.push((name, world.spawn(user, recheck)));
        }
    }
    assert_eq!(tasks.len(), 3);
    for _ in 0..5 {
        advance(StdDuration::from_secs(61)).await;
        settle().await;
    }
    for (name, task) in tasks {
        assert!(
            !task.is_finished(),
            "{name}: ended by an age it does not have"
        );
        task.abort();
    }
}

/// The default is eight hours and only the three tunnels have an age (the clock tests above use a
/// short age: a jump of eight hours would be 480 missed ticks at once, which is no test of the age).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_default_maximum_age_is_eight_hours_for_the_tunnels_only() {
    let world = World::new(&[]).await;
    for (name, _, recheck) in world.sessions() {
        let expected = matches!(recheck, SessionRecheck::RemoteControl { .. })
            .then(|| StdDuration::from_secs(8 * 3600));
        assert_eq!(
            session_max_age(&world.app.state, &recheck),
            expected,
            "{name}"
        );
    }
}

/// `WS_MAX_SESSION_SECS=0` switches the age off: no tunnel is ended by it however long it runs
/// (three hours here, in 20-minute jumps; the tick still asks the account every minute).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn zero_switches_the_maximum_age_off() {
    let world = World::new(&[("WS_MAX_SESSION_SECS", "0")]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    for (name, _, recheck) in world.sessions() {
        assert_eq!(session_max_age(&world.app.state, &recheck), None, "{name}");
    }
    let (_, _, recheck) = world.sessions().remove(0);
    let task = world.spawn(world.owner, recheck);
    for _ in 0..9 {
        advance(StdDuration::from_secs(20 * 60)).await;
        settle().await;
        assert!(!task.is_finished(), "ended with no age limit");
    }
    task.abort();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_maximum_age_does_not_wait_for_the_next_tick() {
    // 30 s: the session ends at 30 s, not at the first tick (60 s); no tick ever ran, so the
    // identity provider was never asked
    let world = World::new(&[("WS_MAX_SESSION_SECS", "30")]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    let (_, _, recheck) = world.sessions().remove(0);
    let task = world.spawn(world.owner, recheck);
    advance(StdDuration::from_secs(29)).await;
    run_ready_tasks().await;
    assert!(!task.is_finished());
    advance(StdDuration::from_secs(2)).await;
    run_ready_tasks().await;
    assert!(
        finished_within_a_second(&task).await,
        "outlived its age until the next tick; the identity provider saw {:?}",
        world.app.stub.admin_calls()
    );
    assert_eq!(task.await.unwrap(), crate::abuse_limits::SessionEnd::MaxAge);
    assert!(
        world.app.stub.admin_calls().is_empty(),
        "the age was reached before the first tick: nothing was asked"
    );
}

/// An age that is NOT a multiple of the tick, reached while a tick has already run: 90 s, the
/// session ends at 90 s (the tick at 60 s was real I/O and is over or in flight: the age is raced
/// against the whole tick, so a slow tick cannot hold the session past it).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_maximum_age_does_not_wait_for_a_tick_that_is_still_running() {
    let world = World::new(&[("WS_MAX_SESSION_SECS", "90")]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    let (_, _, recheck) = world.sessions().remove(0);
    let task = world.spawn(world.owner, recheck);
    advance(StdDuration::from_secs(61)).await;
    // the first tick may be in flight (it is real I/O); the jump to the age does not wait for it
    advance(StdDuration::from_secs(30)).await;
    assert!(
        finished_within_a_second(&task).await,
        "outlived its age while a tick was running; the identity provider saw {:?}",
        world.app.stub.admin_calls()
    );
    assert_eq!(task.await.unwrap(), crate::abuse_limits::SessionEnd::MaxAge);
}

// ---------------------------------------------------------------------------
// the access token's expiry is NOT a bound
// ---------------------------------------------------------------------------

/// OWNER DECISION, pinned: a terminal outlives the 5-minute access token (the SPA refreshes the
/// cookie out of band). A session whose user holds only an EXPIRED token is not ended: the
/// watchdog never reads a token; what bounds it is the account (database + identity provider)
/// and the maximum age.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_session_is_not_ended_by_its_tokens_expiry() {
    use crate::oidc_stub::TokenSpec;
    let world = World::new(&[]).await;
    world.app.stub.set_idp_user(world.owner, IdpUser::Enabled);
    // the token the user opened the session with has long expired (the stub would refuse it)
    let expired = world
        .app
        .stub
        .mint(&TokenSpec::user("owner@idp.test").sub(world.owner).expired());
    assert!(!expired.is_empty());
    let (_, _, recheck) = world.sessions().remove(0);
    let task = world.spawn(world.owner, recheck);
    // 40 minutes: eight token lifetimes
    for _ in 0..40 {
        advance(StdDuration::from_secs(60)).await;
        settle().await;
    }
    assert!(!task.is_finished(), "a session ended with its access token");
    task.abort();

    // and the code says so: the watchdog and its tick read no token, expiry or claim
    let source = crate::source_corpus::MAIN;
    for name in [
        "async fn session_watchdog_within(",
        "async fn ask_the_session_gates(",
        "fn session_max_age(",
    ] {
        let body = source
            .split(name)
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap_or_else(|| panic!("{name} not found"));
        let code: String = body
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "expires_at",
            ".exp",
            "exp:",
            "decode(",
            "bearer",
            "extract_streaming_token",
        ] {
            assert!(!code.contains(forbidden), "{name} reads `{forbidden}`");
        }
    }
}

// ---------------------------------------------------------------------------
// IdpStanding on its own
// ---------------------------------------------------------------------------

/// (Rewritten for O3b, nothing dropped: it called the pure `account_of_body` the watchdog used to have; the rule is the
/// `IdentityAdmin::user_account` port's now (`Enabled` / `Disabled` / `Undecided`), so the same inputs go through the real lookup
/// against the stub.)
#[tokio::test]
async fn only_an_explicit_boolean_decides_the_account() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    let answer = |user: IdpUser| {
        let (stub, oidc, standing) = (&stub, &oidc, &standing);
        async move {
            let id = Uuid::new_v4();
            stub.set_idp_user(id, user);
            standing.account(oidc, id).await
        }
    };
    assert_eq!(
        answer(IdpUser::Raw(r#"{"enabled": true}"#)).await,
        IdpAccount::Active
    );
    assert_eq!(
        answer(IdpUser::Raw(r#"{"enabled": false}"#)).await,
        IdpAccount::Disabled
    );
    for unknown in [
        r#"{}"#,
        r#"{"enabled": "false"}"#,
        r#"{"enabled": null}"#,
        r#"{"enabled": 0}"#,
        r#"[]"#,
        r#""x""#,
    ] {
        assert_eq!(
            answer(IdpUser::Raw(unknown)).await,
            IdpAccount::Unknown,
            "{unknown}"
        );
    }
    assert!(IdpAccount::Disabled.withdraws() && IdpAccount::Gone.withdraws());
    assert!(!IdpAccount::Active.withdraws() && !IdpAccount::Unknown.withdraws());
}

#[tokio::test]
async fn the_lookup_maps_each_answer_and_caches_only_a_real_one() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    let (active, disabled, gone, unregistered) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    stub.set_idp_user(active, IdpUser::Enabled);
    stub.set_idp_user(disabled, IdpUser::Disabled);
    stub.set_idp_user(gone, IdpUser::Missing);
    assert_eq!(standing.account(&oidc, active).await, IdpAccount::Active);
    assert_eq!(
        standing.account(&oidc, disabled).await,
        IdpAccount::Disabled
    );
    assert_eq!(standing.account(&oidc, gone).await, IdpAccount::Gone);
    // the stub answers 204 with no body for a user nobody registered: no verdict
    assert_eq!(
        standing.account(&oidc, unregistered).await,
        IdpAccount::Unknown
    );
    let gets = |stub: &OidcStub| {
        stub.admin_calls()
            .iter()
            .filter(|c| c.method == "GET")
            .count()
    };
    assert_eq!(gets(&stub), 4);
    // the three real answers are cached, the unknown one is asked again
    assert_eq!(standing.account(&oidc, active).await, IdpAccount::Active);
    assert_eq!(
        standing.account(&oidc, disabled).await,
        IdpAccount::Disabled
    );
    assert_eq!(standing.account(&oidc, gone).await, IdpAccount::Gone);
    assert_eq!(gets(&stub), 4, "a cached answer was asked again");
    // an `Unknown` answer is reused for a few seconds (the sessions of one tick share it) ...
    assert_eq!(
        standing.account(&oidc, unregistered).await,
        IdpAccount::Unknown
    );
    assert_eq!(gets(&stub), 4, "an unknown answer was asked again at once");
    // ... and asked again once forgotten (the real expiry, UNKNOWN_TTL, is shorter than a tick)
    assert!(crate::idp_standing::UNKNOWN_TTL < WS_REAUTH_INTERVAL);
    standing.forget(unregistered);
    assert_eq!(
        standing.account(&oidc, unregistered).await,
        IdpAccount::Unknown
    );
    assert_eq!(gets(&stub), 5);
    // one admin token for all of it, and it carries the stub's token
    let tokens: Vec<_> = stub
        .admin_calls()
        .into_iter()
        .filter(|c| c.method == "POST")
        .collect();
    assert_eq!(tokens.len(), 1);
    assert!(
        stub.admin_calls()
            .iter()
            .filter(|c| c.method == "GET")
            .all(|c| c.authorization.as_deref()
                == Some(&format!("Bearer {}", crate::oidc_stub::ADMIN_ACCESS_TOKEN)[..]))
    );
    // a cached answer is reused for less than a tick and not longer
    assert!(ACCOUNT_TTL < WS_REAUTH_INTERVAL);
    // forgotten: asked again, and a changed answer shows
    standing.forget(active);
    stub.set_idp_user(active, IdpUser::Disabled);
    assert_eq!(standing.account(&oidc, active).await, IdpAccount::Disabled);
}

/// Mutant M21 of the run-8 QA (an identity provider that cannot be reached ENDS the session) was
/// not caught by the "unreachable" case of the session tests: there the ADMIN TOKEN request is
/// what fails, which is another branch. Here the token is already held and the user lookup itself
/// meets a dropped connection: no verdict (`Unknown`, the session is kept: fail OPEN, as
/// documented), and the cached token is not asked for again.
#[tokio::test]
async fn an_identity_provider_that_drops_the_user_lookup_after_the_token_was_had_is_no_verdict() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    let standing = IdpStanding::new();
    let user = Uuid::new_v4();
    stub.set_idp_user(user, IdpUser::Enabled);
    assert_eq!(standing.account(&oidc, user).await, IdpAccount::Active);
    // from now on every response closes its connection (a kept-alive one is used up at most once) ...
    stub.set_admin_mode(AdminMode::Unreachable);
    standing.forget(user);
    let _ = standing.account(&oidc, user).await;
    // ... and new connections are dropped without an answer
    stub.drop_connections();
    standing.forget(user);
    assert_eq!(
        standing.account(&oidc, user).await,
        IdpAccount::Unknown,
        "a lookup that got no answer must not be a verdict"
    );
    assert!(!IdpAccount::Unknown.withdraws());
    let tokens = stub
        .admin_calls()
        .iter()
        .filter(|call| call.method == "POST")
        .count();
    assert_eq!(tokens, 1, "the token was had once and kept");
}

#[tokio::test]
async fn a_failed_admin_token_is_not_asked_for_again_for_every_user_of_the_tick() {
    let stub = OidcStub::start().await;
    let oidc = stub.rig();
    stub.set_admin_mode(AdminMode::TokenStatus(500));
    let standing = IdpStanding::new();
    for _ in 0..10 {
        assert_eq!(
            standing.account(&oidc, Uuid::new_v4()).await,
            IdpAccount::Unknown
        );
    }
    let token_requests = stub
        .admin_calls()
        .iter()
        .filter(|c| c.method == "POST")
        .count();
    assert_eq!(token_requests, 1, "one try, not one per user");
}
