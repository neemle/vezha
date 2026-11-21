//! The owner-state gate of the agent side (VEZHA-163).
//!
//! `JoinWithOtp`, `ReconnectWithOtp` and the agent hello used to succeed for the agent of an owner
//! that is blocked, deleted or platform-paused, and every join minted a 30-day trial licence
//! (found by VEZHA-49, pinned by the `enrollment_*` and `handshake_*` snapshots). The HTTP side
//! refuses blocked and deleted accounts (`reject_if_blocked_or_deleted`); the agent side now asks
//! the same question through ONE shared predicate (`owner_standing`) and, in addition to the HTTP
//! side, refuses a platform-paused owner (the HTTP routes never looked at that flag).
//!
//! What this module proves, through the REAL Enrollment and ingress servers over loopback and a
//! disposable Postgres:
//!
//! * join and reconnect of a blocked, deleted, platform-paused or unknown owner are refused with
//!   the answer of a wrong code, BEFORE the code is touched: no attempt is taken from the stored
//!   code, no server row, no licence, no assignment is made;
//! * the hello of such an owner's server is refused with the existing `CLUSTER_DISABLED` reason
//!   and writes nothing to the server row, and the agent is not registered in the hub;
//! * a live stream of an owner who becomes blocked is ended at the next 30 s policy refresh;
//! * an owner that is restored works again with the same code and the same server, no manual step;
//! * a failing owner lookup fails closed (nothing is created, nothing is consumed), and a failing
//!   lookup does not end a live stream (the next refresh that can read the owner decides).
//!
//! The plain tests at the end need no database; the `#[ignore]`d ones need
//! `VEZHA_TEST_DATABASE_URL` (`rust-backend/TESTING.md`).

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::connect_postgres;
use crate::characterization::assert_clean_environment;
use crate::fake_agent::{Enrollment, Inbound, Ingress, default_hello, hello_message};
use crate::grpc_modes::{EnrolmentGuard, EnrolmentLimits};
use crate::http_harness::TestApp;
use crate::oidc_stub::SeedUser;
use crate::pg_test_harness::TestDb;
use crate::proto::v1 as grpc;
use crate::socket_harness::{STEP, within};

/// The answers a wrong or expired code gets: the only refusal a joiner or a reconnecting agent
/// sees, for the owner states too (the caller is not authenticated as the owner).
const JOIN_REFUSAL: &str = "NotFound [0x000C0002] Invalid or expired OTP";
const RECONNECT_REFUSAL: &str = "NotFound [0x000C0003] Invalid or expired OTP";
/// What the owner lookup answers when it cannot run (`db_status`: one fixed text for every
/// database failure).
const DB_FAILURE: &str = "Internal [0x000C000D] database operation failed";

const JOIN_CODE: &str = "111111";
const RECONNECT_CODE: &str = "222222";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    Active,
    Blocked,
    Deleted,
    Paused,
    /// A cluster whose `owner_id` names no `app_users` row (the foreign key is bypassed by the
    /// fixture: nothing in the product makes one, so the gate must not call it fine).
    Unknown,
}

const REFUSED: [Standing; 4] = [
    Standing::Blocked,
    Standing::Deleted,
    Standing::Paused,
    Standing::Unknown,
];

struct Case {
    standing: Standing,
    owner: Uuid,
    cluster: Uuid,
    server: Uuid,
}

struct World {
    app: TestApp,
    admin: tokio_postgres::Client,
    cases: Vec<Case>,
}

impl World {
    async fn create() -> World {
        assert_clean_environment();
        let db = TestDb::create().await.expect("create the test database");
        let admin = connect_postgres(db.url(), "owner-gate-setup")
            .await
            .expect("connect");
        let mut cases = Vec::new();
        for (n, standing) in [
            Standing::Active,
            Standing::Blocked,
            Standing::Deleted,
            Standing::Paused,
            Standing::Unknown,
        ]
        .into_iter()
        .enumerate()
        {
            let mut user = SeedUser::new(&format!("owner-{n}@vezha.test"));
            match standing {
                Standing::Blocked => user = user.blocked(),
                Standing::Deleted => user = user.deleted(),
                _ => {}
            }
            user.insert(&admin).await;
            let cluster = Uuid::new_v4();
            let server = Uuid::new_v4();
            admin
                .batch_execute(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c{n}', 300);
                     INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's{n}');
                     INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '{JOIN_CODE}', NOW() + interval '10 minutes');
                     INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '{RECONNECT_CODE}', NOW() + interval '10 minutes');",
                    user.id
                ))
                .await
                .expect("seed the cluster, the server and the codes");
            if standing == Standing::Paused {
                admin
                    .batch_execute(&format!(
                        "UPDATE app_users SET platform_paused = TRUE WHERE id = '{}'",
                        user.id
                    ))
                    .await
                    .expect("pause the owner");
            }
            if standing == Standing::Unknown {
                // the cluster outlives its owner: the foreign key's cascade does not run for a
                // session in the replica role (a superuser, as the test role is)
                admin
                    .batch_execute(&format!(
                        "SET session_replication_role = replica;
                         DELETE FROM app_users WHERE id = '{}';
                         SET session_replication_role = DEFAULT;",
                        user.id
                    ))
                    .await
                    .expect("remove the owner row behind the cluster's back");
            }
            cases.push(Case {
                standing,
                owner: user.id,
                cluster,
                server,
            });
        }
        let app = TestApp::with_database(db).await;
        World { app, admin, cases }
    }

    fn case(&self, standing: Standing) -> &Case {
        self.cases
            .iter()
            .find(|c| c.standing == standing)
            .expect("a case for the standing")
    }

    async fn exec(&self, sql: &str) {
        self.admin
            .batch_execute(sql)
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }

    /// Everything a refused join, reconnect or hello must leave exactly as it was.
    async fn footprint(&self, case: &Case) -> String {
        let row = self
            .admin
            .query_one(
                "SELECT
                   (SELECT count(*) FROM servers WHERE cluster_id = $1),
                   (SELECT count(*) FROM licenses WHERE customer_id = $2),
                   (SELECT count(*) FROM server_license_assignments sla JOIN servers s ON s.id = sla.server_id WHERE s.cluster_id = $1),
                   COALESCE((SELECT attempts FROM cluster_join_otps WHERE cluster_id = $1), -1),
                   COALESCE((SELECT attempts FROM server_reconnect_otps WHERE server_id = $3), -1),
                   (SELECT COALESCE(agent_version, '-') || '|' || COALESCE(last_seen_at::text, '-') || '|' || COALESCE(last_ip, '-') FROM servers WHERE id = $3)",
                &[&case.cluster, &case.owner, &case.server],
            )
            .await
            .expect("the footprint");
        format!(
            "servers={} licences={} assignments={} join_attempts={} reconnect_attempts={} server_row={}",
            row.get::<_, i64>(0),
            row.get::<_, i64>(1),
            row.get::<_, i64>(2),
            row.get::<_, i32>(3),
            row.get::<_, i32>(4),
            row.get::<_, String>(5),
        )
    }

    /// Does the (unconsumed) code of `case` still exist? A used code is deleted.
    async fn code_exists(&self, table: &str, column: &str, id: Uuid) -> bool {
        let n: i64 = self
            .admin
            .query_one(
                &format!("SELECT count(*) FROM {table} WHERE {column} = $1"),
                &[&id],
            )
            .await
            .expect("count the code")
            .get(0);
        n == 1
    }

    async fn restore(&self, case: &Case) {
        self.exec(&format!(
            "UPDATE app_users SET blocked_at = NULL, deleted_at = NULL, platform_paused = FALSE WHERE id = '{}'",
            case.owner
        ))
        .await;
    }
}

fn join_request(cluster: Uuid, otp: &str) -> grpc::JoinWithOtpRequest {
    grpc::JoinWithOtpRequest {
        otp: otp.to_string(),
        cluster_id: cluster.to_string(),
        hostname: "joiner-01".to_string(),
        os: "linux".to_string(),
        os_version: "6.1".to_string(),
        arch: "x86_64".to_string(),
    }
}

fn reconnect_request(server: Uuid, otp: &str) -> grpc::ReconnectWithOtpRequest {
    grpc::ReconnectWithOtpRequest {
        server_id: server.to_string(),
        reconnect_otp: otp.to_string(),
    }
}

fn status_text(status: &tonic::Status) -> String {
    format!("{:?} {}", status.code(), status.message())
}

async fn welcome_of(ingress: &Ingress, server: Uuid) -> grpc::Welcome {
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open the stream");
    stream.welcome().await
}

// ---------------------------------------------------------------------------
// JoinWithOtp
// ---------------------------------------------------------------------------

/// The owner is judged before the code is touched: nothing is created, no attempt is taken, the
/// code stays for the day the owner is restored, and the answer is a wrong code's answer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn join_of_a_blocked_deleted_paused_or_unknown_owner_is_refused_like_a_wrong_code_and_touches_nothing()
 {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;

    // the answer of a wrong code, for comparison (the active owner's cluster)
    let active = world.case(Standing::Active);
    let wrong = client
        .join_with_otp(join_request(active.cluster, "000000"))
        .await
        .expect_err("a wrong code");
    assert_eq!(status_text(&wrong), JOIN_REFUSAL);

    for standing in REFUSED {
        let case = world.case(standing);
        let before = world.footprint(case).await;
        let refused = client
            .join_with_otp(join_request(case.cluster, JOIN_CODE))
            .await
            .expect_err(&format!("{standing:?}: the owner may not enrol servers"));
        assert_eq!(
            status_text(&refused),
            JOIN_REFUSAL,
            "{standing:?}: the answer is the one of a wrong code"
        );
        assert_eq!(refused.code(), wrong.code());
        assert_eq!(refused.message(), wrong.message());
        assert_eq!(
            world.footprint(case).await,
            before,
            "{standing:?}: no server, no licence, no assignment, no attempt taken, no row touched"
        );
        assert!(
            world
                .code_exists("cluster_join_otps", "cluster_id", case.cluster)
                .await,
            "{standing:?}: the code is not consumed"
        );
        // the refusal was not a one-off: a second try is the same
        let again = client
            .join_with_otp(join_request(case.cluster, JOIN_CODE))
            .await
            .expect_err("again");
        assert_eq!(status_text(&again), JOIN_REFUSAL, "{standing:?}");
    }
}

/// The control: an active owner joins as before and the join mints its trial licence.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn join_of_an_active_owner_still_creates_the_server_and_the_trial_licence() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let before = world.footprint(active).await;
    assert!(
        before.contains("servers=1 licences=0 assignments=0"),
        "{before}"
    );
    let joined = client
        .join_with_otp(join_request(active.cluster, JOIN_CODE))
        .await
        .expect("an active owner's join");
    assert!(!joined.server_id.is_empty());
    let after = world.footprint(active).await;
    assert!(
        after.contains("servers=2 licences=1 assignments=1 join_attempts=-1"),
        "{after}"
    );
    assert!(
        !world
            .code_exists("cluster_join_otps", "cluster_id", active.cluster)
            .await,
        "the code is consumed"
    );
}

/// A cluster that does not exist keeps the answer it always had (a wrong code's): the gate has
/// nothing to say about it, the code check does.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn join_of_an_unknown_cluster_is_still_a_wrong_code() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let refused = client
        .join_with_otp(join_request(Uuid::new_v4(), JOIN_CODE))
        .await
        .expect_err("no such cluster");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
}

/// The refusal is counted against the peer like any wrong code (the answer must not tell the owner
/// states from a wrong guess, nor may a peer probe for them without limit).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_refused_for_the_owner_counts_as_a_failure_of_the_peer() {
    let world = World::create().await;
    let guard = Arc::new(EnrolmentGuard::new(
        EnrolmentLimits {
            lock_cooldown_seconds: 60,
            peer_failure_limit: 20,
            peer_window_seconds: 600,
        },
        0,
    ));
    let enrollment = Enrollment::start_with_guard(&world.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    assert_eq!(guard.tracked_peers(), 0);
    let blocked = world.case(Standing::Blocked);
    client
        .join_with_otp(join_request(blocked.cluster, JOIN_CODE))
        .await
        .expect_err("refused");
    assert_eq!(
        guard.tracked_peers(),
        1,
        "the refusal is a failure of the peer"
    );
}

/// The owner is restored: the same code, the same cluster, no manual step.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_restored_owner_joins_with_the_code_that_was_refused() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    for standing in [Standing::Blocked, Standing::Deleted, Standing::Paused] {
        let case = world.case(standing);
        client
            .join_with_otp(join_request(case.cluster, JOIN_CODE))
            .await
            .expect_err("refused while the owner is out");
        world.restore(case).await;
        let joined = client
            .join_with_otp(join_request(case.cluster, JOIN_CODE))
            .await
            .unwrap_or_else(|status| panic!("{standing:?}: restored: {status:?}"));
        assert!(!joined.server_id.is_empty());
        let after = world.footprint(case).await;
        assert!(
            after.contains("servers=2 licences=1 assignments=1"),
            "{standing:?}: the join made its server and licence only now: {after}"
        );
    }
}

/// When the owner cannot be read the join is refused with the database failure of every other
/// failing statement, and nothing was created or consumed: the lookup is before the code check.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn join_fails_closed_when_the_owner_cannot_be_read_and_works_again_when_it_can() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let before = world.footprint(active).await;
    // only the owner lookup reads this column of this table
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
        .await;
    let failed = client
        .join_with_otp(join_request(active.cluster, JOIN_CODE))
        .await
        .expect_err("fails closed");
    assert_eq!(status_text(&failed), DB_FAILURE);
    assert_eq!(
        world.footprint(active).await,
        before,
        "nothing created, no attempt taken (the lookup is before the code check)"
    );
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    client
        .join_with_otp(join_request(active.cluster, JOIN_CODE))
        .await
        .expect("the database is back: the same code works");
}

// ---------------------------------------------------------------------------
// ReconnectWithOtp
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn reconnect_of_a_blocked_deleted_paused_or_unknown_owner_is_refused_like_a_wrong_code_and_touches_nothing()
 {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let wrong = client
        .reconnect_with_otp(reconnect_request(active.server, "000000"))
        .await
        .expect_err("a wrong code");
    assert_eq!(status_text(&wrong), RECONNECT_REFUSAL);
    for standing in REFUSED {
        let case = world.case(standing);
        let before = world.footprint(case).await;
        let refused = client
            .reconnect_with_otp(reconnect_request(case.server, RECONNECT_CODE))
            .await
            .expect_err(&format!(
                "{standing:?}: the owner may not reconnect servers"
            ));
        assert_eq!(status_text(&refused), RECONNECT_REFUSAL, "{standing:?}");
        assert_eq!(refused.code(), wrong.code());
        assert_eq!(refused.message(), wrong.message());
        assert_eq!(
            world.footprint(case).await,
            before,
            "{standing:?}: no attempt taken, nothing touched"
        );
        assert!(
            world
                .code_exists("server_reconnect_otps", "server_id", case.server)
                .await,
            "{standing:?}: the code is not consumed"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn reconnect_of_an_active_owner_works_and_a_restored_owner_reconnects_with_the_refused_code()
{
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let ok = client
        .reconnect_with_otp(reconnect_request(active.server, RECONNECT_CODE))
        .await
        .expect("an active owner's reconnect");
    assert!(!ok.bootstrap_token.is_empty());
    for standing in [Standing::Blocked, Standing::Deleted, Standing::Paused] {
        let case = world.case(standing);
        client
            .reconnect_with_otp(reconnect_request(case.server, RECONNECT_CODE))
            .await
            .expect_err("refused while the owner is out");
        world.restore(case).await;
        let back = client
            .reconnect_with_otp(reconnect_request(case.server, RECONNECT_CODE))
            .await
            .unwrap_or_else(|status| panic!("{standing:?}: restored: {status:?}"));
        assert!(!back.bootstrap_token.is_empty());
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn reconnect_fails_closed_when_the_owner_cannot_be_read_and_works_again_when_it_can() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let before = world.footprint(active).await;
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
        .await;
    let failed = client
        .reconnect_with_otp(reconnect_request(active.server, RECONNECT_CODE))
        .await
        .expect_err("fails closed");
    assert_eq!(status_text(&failed), DB_FAILURE);
    assert_eq!(world.footprint(active).await, before);
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    client
        .reconnect_with_otp(reconnect_request(active.server, RECONNECT_CODE))
        .await
        .expect("the database is back: the same code works");
}

// ---------------------------------------------------------------------------
// the agent hello
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hello_of_a_blocked_deleted_paused_or_unknown_owners_server_is_rejected_and_writes_nothing()
 {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    for standing in REFUSED {
        let case = world.case(standing);
        let before = world.footprint(case).await;
        let welcome = welcome_of(&ingress, case.server).await;
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Rejected as i32,
            "{standing:?}: {welcome:?}"
        );
        assert_eq!(
            welcome.rejection_reason,
            grpc::RejectionReason::ClusterDisabled as i32,
            "{standing:?}: the existing reason for a cluster that may not connect"
        );
        assert_eq!(
            welcome.rejection_message, "Cluster disabled",
            "{standing:?}"
        );
        assert_eq!(
            welcome.ingest_mode, 0,
            "{standing:?}: no policy is handed out"
        );
        assert!(welcome.metric_config.is_none(), "{standing:?}");
        assert_eq!(
            world.footprint(case).await,
            before,
            "{standing:?}: the hello wrote no agent version, no last_seen_at, no last_ip"
        );
        assert!(
            !hub.is_online(case.server).await,
            "{standing:?}: the agent is not registered"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hello_of_an_active_owner_is_admitted_and_a_restored_owner_is_admitted_again() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let active = world.case(Standing::Active);
    let welcome = welcome_of(&ingress, active.server).await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    for standing in [Standing::Blocked, Standing::Deleted, Standing::Paused] {
        let case = world.case(standing);
        let out = welcome_of(&ingress, case.server).await;
        assert_eq!(out.admission, grpc::AdmissionStatus::Rejected as i32);
        world.restore(case).await;
        let mut stream = ingress
            .open_stream(Some(hello_message(default_hello(case.server))), &[])
            .await
            .expect("open");
        let back = stream.welcome().await;
        assert_eq!(
            back.admission,
            grpc::AdmissionStatus::Admitted as i32,
            "{standing:?}: restored: {back:?}"
        );
        within("the agent to register", STEP, async {
            while !hub.is_online(case.server).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

/// The hello of a server that does not exist keeps its answer; and with the owner unreadable the
/// hello fails with the database failure, never with an admission.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_hello_fails_closed_when_the_owner_cannot_be_read() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let active = world.case(Standing::Active);
    let before = world.footprint(active).await;
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
        .await;
    let failed = match ingress
        .open_stream(Some(hello_message(default_hello(active.server))), &[])
        .await
    {
        Ok(mut stream) => match stream.next(STEP).await {
            Inbound::Failed(status) => status,
            other => panic!("the hello must fail, got {other:?}"),
        },
        Err(status) => status,
    };
    assert_eq!(status_text(&failed), DB_FAILURE);
    assert_eq!(world.footprint(active).await, before, "nothing written");
    assert!(!hub.is_online(active.server).await, "not registered");
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    let welcome = welcome_of(&ingress, active.server).await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
}

// ---------------------------------------------------------------------------
// a live stream
// ---------------------------------------------------------------------------

/// The paused clock, moved by `by`, resumed at once so real I/O goes on (the pattern of
/// `grpc_ingress_tests`).
async fn jump_clock(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

async fn wait_online(hub: &crate::grpc_modes::AgentHub, server: Uuid) {
    within("the hub to register the agent", STEP, async {
        while !hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

async fn wait_offline(hub: &crate::grpc_modes::AgentHub, server: Uuid) {
    within("the hub to deregister the agent", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// An owner who is blocked (or paused, or deleted) while the agent is connected: the next policy
/// refresh ends the stream (no further policy is sent), the agent leaves the hub, the server row
/// is untouched, and when the owner is restored the agent reconnects.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_live_stream_ends_at_the_next_refresh_after_its_owner_is_blocked_paused_or_deleted() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let case = world.case(Standing::Active);
    for (label, sql) in [
        (
            "blocked",
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{owner}'",
        ),
        (
            "deleted",
            "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner}'",
        ),
        (
            "paused",
            "UPDATE app_users SET platform_paused = TRUE WHERE id = '{owner}'",
        ),
    ] {
        let mut stream = ingress
            .open_stream(Some(hello_message(default_hello(case.server))), &[])
            .await
            .expect("open");
        assert_eq!(
            stream.welcome().await.admission,
            grpc::AdmissionStatus::Admitted as i32,
            "{label}: admitted while the owner is active"
        );
        wait_online(&hub, case.server).await;
        // a refresh while the owner is fine keeps the stream and sends its policy
        jump_clock(Duration::from_secs(31)).await;
        assert!(
            matches!(stream.next(STEP).await, Inbound::Message(_)),
            "{label}: an active owner's refresh sends the policy"
        );
        assert!(
            matches!(stream.next(STEP).await, Inbound::Message(_)),
            "{label}: (config, then policy)"
        );
        let before = world.footprint(case).await;
        world
            .exec(&sql.replace("{owner}", &case.owner.to_string()))
            .await;
        jump_clock(Duration::from_secs(30)).await;
        match stream.next(STEP).await {
            Inbound::Closed | Inbound::Failed(_) => {}
            other => panic!("{label}: the stream must end at the refresh, got {other:?}"),
        }
        wait_offline(&hub, case.server).await;
        assert_eq!(
            world.footprint(case).await,
            before,
            "{label}: the server row is not altered by the end of the stream"
        );
        // restored: the agent comes back, no manual step
        world.restore(case).await;
    }
    let mut again = ingress
        .open_stream(Some(hello_message(default_hello(case.server))), &[])
        .await
        .expect("open");
    assert_eq!(
        again.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    wait_online(&hub, case.server).await;
}

/// A refresh that cannot read the owner does not end the stream: only a read that says the owner
/// is out does (a blip of the database must not drop every connected agent; a NEW stream, which
/// needs the answer, fails closed above).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refresh_that_cannot_read_the_owner_keeps_the_stream_until_it_can() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let case = world.case(Standing::Active);
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(case.server))), &[])
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    wait_online(&hub, case.server).await;
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
        .await;
    jump_clock(Duration::from_secs(31)).await;
    assert!(
        matches!(stream.poll_now().await, Inbound::Silent),
        "the lookup failed: no policy, and the stream is not ended"
    );
    assert!(hub.is_online(case.server).await);
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
            case.owner
        ))
        .await;
    jump_clock(Duration::from_secs(30)).await;
    match stream.next(STEP).await {
        Inbound::Closed | Inbound::Failed(_) => {}
        other => panic!("the next refresh that can read the owner ends the stream, got {other:?}"),
    }
    wait_offline(&hub, case.server).await;
}

// ---------------------------------------------------------------------------
// plain tier: the rule and where it is called
// ---------------------------------------------------------------------------

use crate::datetime;
use crate::owner_standing::OwnerState;

const GRPC_MODES_SOURCE: &str = include_str!("grpc_modes.rs");
const MAIN_SOURCE: &str = include_str!("main.rs");

#[test]
fn the_classification_is_deleted_then_blocked_then_paused_and_only_active_may_run_agents() {
    let now = Some(datetime::now());
    let cases = [
        // (present, deleted, blocked, paused) -> state
        ((true, None, None, false), OwnerState::Active),
        ((true, None, None, true), OwnerState::PlatformPaused),
        ((true, None, now, false), OwnerState::Blocked),
        ((true, None, now, true), OwnerState::Blocked),
        ((true, now, None, false), OwnerState::Deleted),
        ((true, now, now, false), OwnerState::Deleted),
        ((true, now, now, true), OwnerState::Deleted),
        ((true, now, None, true), OwnerState::Deleted),
        ((false, None, None, false), OwnerState::Missing),
        ((false, now, now, true), OwnerState::Missing),
    ];
    for ((present, deleted, blocked, paused), want) in cases {
        let got = OwnerState::classify(present, deleted, blocked, paused);
        assert_eq!(
            got,
            want,
            "present={present} deleted={} blocked={} paused={paused}",
            deleted.is_some(),
            blocked.is_some()
        );
        assert_eq!(got.may_run_agents(), want == OwnerState::Active);
    }
}

/// The agent side has no copy of the rule: it asks `owner_standing`, whose statement and
/// classification the HTTP side's `read_account_standing` uses too. A second `blocked_at` /
/// `deleted_at` check creeping into either file would be a second definition of "blocked".
#[test]
fn both_sides_use_the_one_predicate_and_neither_has_its_own_copy() {
    // (`deleted_at` also marks soft-deleted LICENCES in grpc_modes.rs: only the user mark is pinned)
    for mark in ["blocked_at"] {
        assert!(
            !GRPC_MODES_SOURCE.contains(mark),
            "grpc_modes.rs must not read `{mark}` itself: ask owner_standing"
        );
    }
    assert!(MAIN_SOURCE.contains("owner_standing::read_user(client, user_id)"));
    assert!(
        !MAIN_SOURCE.contains("SELECT blocked_at, deleted_at, is_admin FROM app_users"),
        "the HTTP side's own copy of the status statement is gone"
    );
    for call in [
        "owner_standing::read_owner_of_cluster(db, cluster_id)",
        "owner_standing::read_owner_of_server(db, server_id)",
    ] {
        assert_eq!(GRPC_MODES_SOURCE.matches(call).count(), 1, "`{call}`");
    }
}

/// Each entry point makes ONE early call to the gate: the join and the reconnect before the code
/// is validated (which takes an attempt), the hello before the server row is written, and the
/// live stream's refresh before the policy is resolved.
#[test]
fn the_gate_is_one_early_call_in_each_entry_point() {
    fn slice<'a>(from: &str, to: &str) -> &'a str {
        let start = GRPC_MODES_SOURCE
            .find(from)
            .unwrap_or_else(|| panic!("`{from}`"));
        let end = GRPC_MODES_SOURCE[start..]
            .find(to)
            .unwrap_or_else(|| panic!("`{to}` after `{from}`"))
            + start;
        &GRPC_MODES_SOURCE[start..end]
    }
    let at = |text: &str, needle: &str| text.find(needle).unwrap_or_else(|| panic!("`{needle}`"));
    let join = slice(
        "async fn do_join_with_otp(",
        "async fn do_reconnect_with_otp(",
    );
    assert_eq!(join.matches("cluster_owner_may_run_agents(").count(), 1);
    let gate = at(join, "cluster_owner_may_run_agents(");
    assert!(
        gate < at(join, "validate_join_otp("),
        "the join gate is before the code check"
    );
    assert!(
        gate < at(join, "create_server_record(") && gate < at(join, "issue_trial_license("),
        "and before any row or licence"
    );
    let reconnect = slice("async fn do_reconnect_with_otp(", "#[tonic::async_trait]");
    assert_eq!(reconnect.matches("server_owner_may_run_agents(").count(), 1);
    assert!(
        at(reconnect, "server_owner_may_run_agents(") < at(reconnect, "validate_reconnect_otp("),
        "the reconnect gate is before the code check"
    );
    let hello = slice("async fn resolve_admission(", "async fn send_welcome(");
    assert_eq!(hello.matches("server_owner_may_run_agents(").count(), 1);
    assert!(
        at(hello, "server_owner_may_run_agents(") < at(hello, "UPDATE servers SET agent_version"),
        "the hello gate is before the hello is written to the server row"
    );
    let refresh = slice(
        "async fn run_policy_loop(",
        "pub(crate) async fn compute_license_days(",
    );
    assert_eq!(refresh.matches("server_owner_may_run_agents(").count(), 1);
    assert!(
        at(refresh, "server_owner_may_run_agents(") < at(refresh, "resolve_server_policy("),
        "the refresh gate is before the policy is resolved"
    );
}
