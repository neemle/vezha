//! The owner-state gate of the agent side (VEZHA-163).
//!
//! `JoinWithOtp`, `ReconnectWithOtp` and the agent hello used to succeed for the agent of an owner
//! that is blocked, deleted or platform-paused, and every join minted a 30-day trial licence
//! (found by VEZHA-49, pinned by the `enrollment_*` and `handshake_*` snapshots). The HTTP side
//! refuses blocked and deleted accounts (`reject_if_blocked_or_deleted`); the agent side now asks
//! the same question through ONE shared predicate (`owner_standing`) and, in addition to the HTTP
//! side, refuses a platform-paused owner (the HTTP routes did not look at that flag until VEZHA-91).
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
            // seen before (a legacy server in service): since VEZHA-158 a bare-id hello for a
            // server with no secret that was never seen is refused as an identity failure, before
            // the owner gate these tests are about
            admin
                .batch_execute(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{}', 'c{n}', 300);
                     INSERT INTO servers (id, cluster_id, name, last_seen_at) VALUES ('{server}', '{cluster}', 's{n}', TIMESTAMPTZ '2000-01-01');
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

/// VEZHA-159 TL: the order of the checks of a hello is proof -> replay memory -> owner gate. A
/// server with an identity secret whose owner may not connect: the first hello with a good proof
/// meets the owner gate ("Cluster disabled", the proof is spent), and the SAME hello again is
/// refused as a replay with the answer of a wrong proof, NOT with "Cluster disabled": a captured
/// hello must not tell its holder anything the proof of a fresh hello would not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_replayed_hello_of_a_refused_owner_is_not_told_cluster_disabled() {
    const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let case = world.case(Standing::Blocked);
    world
        .exec(&format!(
            "UPDATE servers SET identity_secret = decode('{SECRET_HEX}', 'hex') WHERE id = '{}'",
            case.server
        ))
        .await;
    let now = crate::datetime::unix_now();
    let hello = |nonce: &str| {
        crate::fake_agent::sign_hello(default_hello(case.server), SECRET_HEX, nonce, now)
    };
    let answer = |hello: grpc::Hello| {
        let ingress = &ingress;
        async move {
            let mut stream = ingress
                .open_stream(Some(hello_message(hello)), &[])
                .await
                .expect("open the stream");
            let welcome = stream.welcome().await;
            (welcome.rejection_reason, welcome.rejection_message)
        }
    };
    let first = hello(&"ab".repeat(16));
    let fresh = answer(first.clone()).await;
    assert_eq!(
        fresh,
        (
            grpc::RejectionReason::ClusterDisabled as i32,
            "Cluster disabled".to_string()
        ),
        "a fresh proof of a refused owner meets the owner gate"
    );
    let mut wrong = hello(&"cd".repeat(16));
    wrong.identity_hmac_hex = "ab".repeat(32);
    let wrong = answer(wrong).await;
    assert_ne!(wrong, fresh);
    assert_eq!(
        answer(first).await,
        wrong,
        "the replay is answered like a wrong proof, not with the owner gate's text"
    );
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
    // The owner is blocked BEFORE the column is back (TL of VEZHA-163): the refresh that failed
    // above runs on its own task, and one that was still in flight when the column came back
    // read an owner who was not yet blocked and sent a policy (flaky, 1 run in 3 on the merged
    // tree). Whenever a refresh can read the owner again, the owner is already out.
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
            case.owner
        ))
        .await;
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    jump_clock(Duration::from_secs(30)).await;
    match stream.next(STEP).await {
        Inbound::Closed | Inbound::Failed(_) => {}
        other => panic!("the next refresh that can read the owner ends the stream, got {other:?}"),
    }
    wait_offline(&hub, case.server).await;
}

// ---------------------------------------------------------------------------
// MintCert (QA of VEZHA-163: the same hole, a token issued before the owner went out)
// ---------------------------------------------------------------------------

/// What a caller can see of a refusal, all of it: code, message, the binary details and every
/// metadata entry (a trailer that differed would be a side channel the text comparison misses).
fn wire(status: &tonic::Status) -> String {
    let mut metadata: Vec<String> = status
        .metadata()
        .clone()
        .into_headers()
        .iter()
        // (`date` is the server's clock at the second the answer was written: two refusals a
        // second apart differ in it and in nothing the refusal decides)
        .filter(|(name, _)| name.as_str() != "date")
        .map(|(name, value)| format!("{}={:?}", name.as_str(), value))
        .collect();
    metadata.sort();
    format!(
        "{:?}|{}|{:?}|{}",
        status.code(),
        status.message(),
        status.details(),
        metadata.join(";")
    )
}

/// The refusal of a bootstrap token that cannot be used, as the unknown-token tests pin it.
const MINT_REFUSAL: &str = "Unauthenticated [0x000C0004] Invalid bootstrap token";

const OWNER_OUT_SQL: [(&str, &str); 3] = [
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
];

impl World {
    async fn identity_secret(&self, server: Uuid) -> Option<Vec<u8>> {
        self.admin
            .query_one(
                "SELECT identity_secret FROM servers WHERE id = $1",
                &[&server],
            )
            .await
            .expect("read the identity secret")
            .get(0)
    }

    /// A bootstrap token the REAL way: a reconnect with a fresh code (the owner must be in good
    /// standing at that moment, which is the point of the tests that use it).
    async fn token_via_reconnect(
        &self,
        client: &crate::fake_agent::EnrollmentClient,
        case: &Case,
    ) -> String {
        self.exec(&format!(
            "DELETE FROM server_reconnect_otps WHERE server_id = '{}';
             INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{}', '{RECONNECT_CODE}', NOW() + interval '10 minutes');",
            case.server, case.server
        ))
        .await;
        client
            .reconnect_with_otp(reconnect_request(case.server, RECONNECT_CODE))
            .await
            .expect("reconnect while the owner is in good standing")
            .bootstrap_token
    }
}

fn mint_request(token: &str) -> grpc::MintCertRequest {
    grpc::MintCertRequest {
        bootstrap_token: token.to_string(),
        ..Default::default()
    }
}

/// A token issued while the owner was fine (it lives 30 minutes) mints nothing once the owner is
/// blocked, deleted or paused: the answer is the one of any token that cannot be used (nothing
/// tells the owner's state), the certificate is not signed, the server's identity secret is not
/// rotated, the token is spent; the owner is restored and a NEW token mints again.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_issued_before_the_owner_went_out_mints_nothing_and_a_restored_owner_mints_again() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    // the answer for a token that never existed, for comparison
    let unknown = client
        .mint_cert(mint_request(&format!(
            "{}:{}",
            Uuid::new_v4(),
            Uuid::new_v4().simple()
        )))
        .await
        .expect_err("an unknown token");
    assert_eq!(status_text(&unknown), MINT_REFUSAL);
    for (label, sql) in OWNER_OUT_SQL {
        let standing = match label {
            "blocked" => Standing::Blocked,
            "deleted" => Standing::Deleted,
            _ => Standing::Paused,
        };
        let case = world.case(standing);
        world.restore(case).await;
        let token = world.token_via_reconnect(&client, case).await;
        assert_eq!(world.identity_secret(case.server).await, None, "{label}");
        world
            .exec(&sql.replace("{owner}", &case.owner.to_string()))
            .await;
        let refused = client
            .mint_cert(mint_request(&token))
            .await
            .expect_err(&format!("{label}: the owner is out: no certificate"));
        assert_eq!(status_text(&refused), MINT_REFUSAL, "{label}");
        assert_eq!(
            wire(&refused),
            wire(&unknown),
            "{label}: byte for byte the answer of an unknown token"
        );
        assert_eq!(
            world.identity_secret(case.server).await,
            None,
            "{label}: the identity secret was not set or rotated"
        );
        // the token is spent (as for a deleted server), also after the owner is restored
        world.restore(case).await;
        let again = client
            .mint_cert(mint_request(&token))
            .await
            .expect_err("the spent token");
        assert_eq!(status_text(&again), MINT_REFUSAL, "{label}");
        // restored: a token of the reconnect (the agent's operator runs it again) mints
        let fresh = world.token_via_reconnect(&client, case).await;
        let minted = client
            .mint_cert(mint_request(&fresh))
            .await
            .unwrap_or_else(|status| panic!("{label}: restored: {status:?}"));
        assert_eq!(minted.identity_secret_hex.len(), 64, "{label}");
        assert_eq!(
            world.identity_secret(case.server).await.map(|s| s.len()),
            Some(32),
            "{label}"
        );
    }
}

/// The control: the active owner's token mints, as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_of_an_active_owner_still_mints() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let token = world.token_via_reconnect(&client, active).await;
    client
        .mint_cert(mint_request(&token))
        .await
        .expect("an active owner's token mints");
}

/// With the owner unreadable the mint fails closed with the database failure (never a
/// certificate), nothing is rotated, and the token is given back (VEZHA-252: it used to be spent;
/// `mint_token_tests` proves the same token mints); when the database is back a new token mints.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_mint_fails_closed_when_the_owner_cannot_be_read() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let token = world.token_via_reconnect(&client, active).await;
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused TO platform_paused_gone")
        .await;
    let failed = client
        .mint_cert(mint_request(&token))
        .await
        .expect_err("fails closed");
    assert_eq!(status_text(&failed), DB_FAILURE);
    assert_eq!(world.identity_secret(active.server).await, None);
    world
        .exec("ALTER TABLE app_users RENAME COLUMN platform_paused_gone TO platform_paused")
        .await;
    let fresh = world.token_via_reconnect(&client, active).await;
    client
        .mint_cert(mint_request(&fresh))
        .await
        .expect("the database is back: a new token mints");
}

// ---------------------------------------------------------------------------
// QA black box: wire identity, no leak between the owner states, the race
// ---------------------------------------------------------------------------

/// Every refusal of an owner who is out is, BYTE FOR BYTE (code, message, details, metadata), the
/// answer of a wrong code: a joiner or a reconnecting agent cannot tell a blocked, deleted,
/// paused or unknown owner from a mistyped code. The hello's refusal is the same bytes for all
/// four states (nothing tells them apart), and differs from nothing the caller could not
/// already see.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_refusals_do_not_tell_the_owner_states_apart_byte_for_byte() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let active = world.case(Standing::Active);
    let wrong_join = wire(
        &client
            .join_with_otp(join_request(active.cluster, "000000"))
            .await
            .expect_err("wrong"),
    );
    let wrong_reconnect = wire(
        &client
            .reconnect_with_otp(reconnect_request(active.server, "000000"))
            .await
            .expect_err("wrong"),
    );
    for standing in REFUSED {
        let case = world.case(standing);
        let join = client
            .join_with_otp(join_request(case.cluster, JOIN_CODE))
            .await
            .expect_err("refused");
        assert_eq!(wire(&join), wrong_join, "{standing:?}: join");
        // and the right code of the owner who is out is no different from a wrong one
        let wrong_here = client
            .join_with_otp(join_request(case.cluster, "000000"))
            .await
            .expect_err("wrong");
        assert_eq!(wire(&wrong_here), wrong_join, "{standing:?}: wrong code");
        let reconnect = client
            .reconnect_with_otp(reconnect_request(case.server, RECONNECT_CODE))
            .await
            .expect_err("refused");
        assert_eq!(wire(&reconnect), wrong_reconnect, "{standing:?}: reconnect");
    }
    // the hello: the same encoded Welcome for the four states
    let ingress = Ingress::start(&world.app.state).await;
    let mut encoded = Vec::new();
    for standing in REFUSED {
        let welcome = welcome_of(&ingress, world.case(standing).server).await;
        encoded.push((standing, prost::Message::encode_to_vec(&welcome)));
    }
    for (standing, bytes) in &encoded {
        assert_eq!(
            bytes, &encoded[0].1,
            "{standing:?}: the hello's refusal is the same bytes for every owner state"
        );
    }
}

/// The owner changes state WHILE joins are in flight (the race between the owner check and the
/// redeem). A join is judged at one moment: whatever the interleaving, every join either made its
/// server, its licence, its assignment and consumed its code, or touched NOTHING (code intact, no
/// attempt taken); nothing is half done, nothing is made twice; and once the owner is out for
/// good no join succeeds.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn joins_racing_an_owner_who_is_blocked_and_unblocked_are_all_or_nothing() {
    const CLUSTERS: usize = 40;
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.case(Standing::Active).owner;
    let mut clusters = Vec::new();
    for n in 0..CLUSTERS {
        let cluster = Uuid::new_v4();
        world
            .exec(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'race{n}', 300);
                 INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '{JOIN_CODE}', NOW() + interval '10 minutes');"
            ))
            .await;
        clusters.push(cluster);
    }
    let joins: Vec<_> = clusters
        .iter()
        .map(|cluster| {
            let client = client.clone();
            let cluster = *cluster;
            tokio::spawn(async move {
                // spread over the toggling
                tokio::time::sleep(Duration::from_millis((cluster.as_u128() % 40) as u64)).await;
                client.join_with_otp(join_request(cluster, JOIN_CODE)).await
            })
        })
        .collect();
    // the owner flips in and out while the joins run
    for flip in 0..16 {
        let sql = if flip % 2 == 0 {
            format!("UPDATE app_users SET blocked_at = NOW() WHERE id = '{owner}'")
        } else {
            format!("UPDATE app_users SET blocked_at = NULL WHERE id = '{owner}'")
        };
        world.exec(&sql).await;
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    let mut results = Vec::new();
    for join in joins {
        results.push(within("a racing join", STEP, join).await.expect("joined"));
    }
    let (mut made, mut refused) = (0, 0);
    let mut licensed = 0i64;
    for (cluster, result) in clusters.iter().zip(&results) {
        let row = world
            .admin
            .query_one(
                "SELECT
                   (SELECT count(*) FROM servers WHERE cluster_id = $1),
                   (SELECT count(*) FROM server_license_assignments sla JOIN servers s ON s.id = sla.server_id WHERE s.cluster_id = $1),
                   (SELECT count(*) FROM cluster_join_otps WHERE cluster_id = $1),
                   COALESCE((SELECT attempts FROM cluster_join_otps WHERE cluster_id = $1), 0)",
                &[cluster],
            )
            .await
            .expect("the cluster's rows");
        let (servers, assignments, codes, attempts) = (
            row.get::<_, i64>(0),
            row.get::<_, i64>(1),
            row.get::<_, i64>(2),
            row.get::<_, i32>(3),
        );
        match result {
            Ok(joined) => {
                made += 1;
                // VEZHA-164: the owner's one trial goes to the first join that wins, the
                // others make their server without a licence
                assert_eq!(
                    (servers, codes),
                    (1, 0),
                    "a join that answered made its server once and used its code: {joined:?}"
                );
                assert!(assignments <= 1, "at most the one trial: {joined:?}");
                licensed += assignments;
            }
            Err(status) => {
                refused += 1;
                assert_eq!(status_text(status), JOIN_REFUSAL);
                assert_eq!(
                    (servers, assignments, codes, attempts),
                    (0, 0, 1, 0),
                    "a refused join touched nothing"
                );
            }
        }
    }
    eprintln!("race: {made} joins made, {refused} refused (of {CLUSTERS})");
    assert_eq!(
        licensed,
        i64::from(made > 0),
        "the owner got its one trial if any join was made, and never a second"
    );
    // the owner is out for good: no join succeeds any more
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{owner}'"
        ))
        .await;
    for cluster in &clusters {
        let late = client
            .join_with_otp(join_request(*cluster, JOIN_CODE))
            .await;
        if let Ok(joined) = &late {
            // only the clusters whose join already succeeded had their code used: a second join
            // of a used code is a wrong code anyway, never a success
            panic!("a join succeeded after the owner was blocked for good: {joined:?}");
        }
    }
}

/// QA quantification of the per-peer limit (VEZHA-165 / VEZHA-230) for an owner who is out. The
/// refusal of the gate counts against the peer like a wrong code: with the DEFAULT limits (20
/// failures in a 600 s window) the 21st join of one address is throttled, and the throttle does
/// not end with the owner's block: after the owner is restored the RIGHT code is refused until
/// the window that began at the peer's first failure has run out (at most 600 s), then works.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_peer_that_retried_a_blocked_owners_join_is_throttled_until_its_window_ends() {
    let world = World::create().await;
    let guard = Arc::new(EnrolmentGuard::new(EnrolmentLimits::default(), 0));
    let enrollment = Enrollment::start_with_guard(&world.app.state, guard.clone()).await;
    let client = enrollment.client().await;
    let blocked = world.case(Standing::Blocked);
    let limit = EnrolmentLimits::default().peer_failure_limit;
    assert_eq!(
        (limit, EnrolmentLimits::default().peer_window_seconds),
        (20, 600)
    );
    for _ in 0..limit {
        client
            .join_with_otp(join_request(blocked.cluster, JOIN_CODE))
            .await
            .expect_err("refused while the owner is out");
    }
    world.restore(blocked).await;
    // the owner is fine, the code is right, the peer is throttled (the answer of a wrong code)
    let throttled = client
        .join_with_otp(join_request(blocked.cluster, JOIN_CODE))
        .await
        .expect_err("the peer used up its failures");
    assert_eq!(status_text(&throttled), JOIN_REFUSAL);
    assert!(
        world
            .code_exists("cluster_join_otps", "cluster_id", blocked.cluster)
            .await,
        "the throttled call did not touch the code"
    );
    // just before the window ends: still throttled; after it: the join works
    guard.advance_clock(Duration::from_secs(590));
    client
        .join_with_otp(join_request(blocked.cluster, JOIN_CODE))
        .await
        .expect_err("still inside the 600 s window");
    guard.advance_clock(Duration::from_secs(20));
    // (the guard's clock is ahead of the database's: keep the code alive for the new instant)
    world
        .exec(&format!(
            "UPDATE cluster_join_otps SET expires_at = NOW() + interval '2 hours' WHERE cluster_id = '{}'",
            blocked.cluster
        ))
        .await;
    client
        .join_with_otp(join_request(blocked.cluster, JOIN_CODE))
        .await
        .expect("the window ran out: the restored owner's join works");
}

// ---------------------------------------------------------------------------
// plain tier: the rule and where it is called
// ---------------------------------------------------------------------------

use crate::datetime;
use crate::owner_standing::OwnerState;

const GRPC_MODES_SOURCE: &str = crate::source_corpus::GRPC_MODES;
const MAIN_SOURCE: &str = crate::source_corpus::MAIN;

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
    assert!(
        !GRPC_MODES_SOURCE.contains("blocked_at"),
        "grpc_modes.rs must not read `blocked_at` itself: ask owner_standing"
    );
    // (VEZHA-35 PG2c-3: the HTTP side reads the account through the access port, whose adapter applies the same domain
    // classification `OwnerState::classify`; the in-tree `read_user` is the evaluator's alone)
    assert!(MAIN_SOURCE.contains(".account_standing(*user_id)"));
    assert!(!MAIN_SOURCE.contains("owner_standing::read_user(client, user_id)"));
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
        gate < at(join, "redeem_join_otp("),
        "and before the redeem that makes the server and its licence (VEZHA-166)"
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
    // the refresh does not ask a second question: the policy statement reads the owner's standing
    // (merged by QA of VEZHA-163: one query less per live stream every 30 s) and the one gate
    // classifies it, before anything of the refresh is sent or cached
    assert_eq!(refresh.matches("server_owner_may_run_agents(").count(), 0);
    assert_eq!(refresh.matches("owner_gate(Some(policy.owner)").count(), 1);
    assert!(
        at(refresh, "resolve_server_policy(") < at(refresh, "owner_gate(Some(policy.owner)"),
        "the refresh reads the owner with the policy"
    );
    assert!(
        at(refresh, "owner_gate(Some(policy.owner)") < at(refresh, "compute_license_days(")
            && at(refresh, "owner_gate(Some(policy.owner)")
                < at(refresh, "send_policy_update(hub, server_id, generation"),
        "the gate is before anything is cached or sent for an owner who is out"
    );
    // MintCert: after the token is spent, before the server is looked at or a certificate signed
    let mint = slice("async fn mint_cert(", "struct AgentControlGrpcService");
    assert_eq!(mint.matches("server_owner_may_run_agents(").count(), 1);
    assert!(
        at(mint, "consume_bootstrap_token(") < at(mint, "server_owner_may_run_agents(")
            && at(mint, "server_owner_may_run_agents(") < at(mint, "ensure_server_exists(")
            && at(mint, "server_owner_may_run_agents(") < at(mint, "mint_agent_cert("),
        "the mint gate is before the certificate is signed and the identity secret rotated"
    );
}

/// Every refusal of an owner who is out is one warning, and a blocked customer's agents retry
/// every few seconds: the one `warn!` of the gate sits behind the process-wide `LogGate`
/// (VEZHA-213), so the log gets one line per window with the count it held back, not one line
/// per refusal (TL of VEZHA-163; the throttle itself is tested with the JWKS warning).
#[test]
fn the_refusal_warning_of_the_gate_is_rate_limited() {
    let start = GRPC_MODES_SOURCE
        .find("fn owner_gate(")
        .expect("the gate function");
    let end = GRPC_MODES_SOURCE[start..]
        .find("async fn cluster_owner_may_run_agents(")
        .expect("the cluster wrapper after the gate")
        + start;
    let gate = &GRPC_MODES_SOURCE[start..end];
    assert_eq!(gate.matches("warn!(").count(), 1, "one warning in the gate");
    let admit = gate.find("OWNER_REFUSED_WARN.admit(").expect("throttled");
    assert!(
        admit < gate.find("warn!(").unwrap(),
        "the warning is inside the throttle's admission"
    );
    assert!(gate.contains("similar_refusals_held_back = held_back"));
}
