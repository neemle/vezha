//! VEZHA-35 PG2c-3, database tier: HOW MANY CHECKOUTS OF THE DIRECTORY POOL A REQUEST (AND A TICK OF THE WATCHDOG) MAKES.
//!
//! Every read of the gates and of the account standing is one call of a port and one checkout of the directory pool (the adapter takes
//! one connection per call and gives it back before the next: a pool of ONE serves every gate). The pool is therefore the first queue of
//! a request, and what a request asks of it is the number of its port calls, one after the other. This test counts them: the real ports
//! are wrapped in counters, a request of each family is made, and the calls are listed in order. The numbers are pinned (a handler that
//! adds a read, or a gate that reads twice, is red here and must say so), and they are the numbers behind the sizing of the pool and the
//! acquire bound (TESTING.md `## VEZHA-35 PG2c-3`).

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterDirectory, ClusterOwner, RepoError, ServerOwner};
use vezha_domain::access::OwnerStanding;
use vezha_domain::policy::LicenceFacts;

use super::qa_pg2c1_bulk::SERIAL;
use super::{Built, Env, SUITE, TestDirs, Who, assert_clean_environment, build_database_app, call};
use crate::http::auth_support::AuthContext;
use crate::http::ws_session::{SessionRecheck, session_tick};

type Log = Arc<Mutex<Vec<&'static str>>>;

struct CountingAccess {
    inner: Arc<dyn ClusterAccess>,
    log: Log,
}

impl CountingAccess {
    fn note(&self, what: &'static str) {
        self.log.lock().unwrap().push(what);
    }
}

#[tonic::async_trait]
impl ClusterAccess for CountingAccess {
    async fn owner(&self, cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        self.note("owner");
        self.inner.owner(cluster).await
    }
    async fn member_role(&self, cluster: Uuid, user: Uuid) -> Result<Option<String>, RepoError> {
        self.note("member_role");
        self.inner.member_role(cluster, user).await
    }
    async fn holds_grant(&self, cluster: Uuid, user: Uuid) -> Result<bool, RepoError> {
        self.note("holds_grant");
        self.inner.holds_grant(cluster, user).await
    }
    async fn server_cluster(&self, server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.note("server_cluster");
        self.inner.server_cluster(server).await
    }
    async fn server_paused(&self, server: Uuid) -> Result<Option<bool>, RepoError> {
        self.note("server_paused");
        self.inner.server_paused(server).await
    }
    async fn server_licences(&self, server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        self.note("server_licences");
        self.inner.server_licences(server).await
    }
    async fn licence_of_server_owner(
        &self,
        server: Uuid,
        licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        self.note("licence_of_server_owner");
        self.inner.licence_of_server_owner(server, licence).await
    }
    async fn account_standing(&self, user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        self.note("account_standing");
        self.inner.account_standing(user).await
    }
}

struct CountingDirectory {
    inner: Arc<dyn ClusterDirectory>,
    log: Log,
}

#[tonic::async_trait]
impl ClusterDirectory for CountingDirectory {
    async fn owner(&self, cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.log.lock().unwrap().push("directory.owner");
        self.inner.owner(cluster).await
    }
    async fn server_owner(&self, server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        self.log.lock().unwrap().push("directory.server_owner");
        self.inner.server_owner(server).await
    }
}

fn count_the_ports(built: &mut Built) -> Log {
    let log: Log = Arc::default();
    let mut state = (*built.app.state).clone();
    state.ports = Arc::new(vezha_application::Ports {
        cluster_access: Arc::new(CountingAccess {
            inner: state.ports.cluster_access.clone(),
            log: log.clone(),
        }),
        clusters: Arc::new(CountingDirectory {
            inner: state.ports.clusters.clone(),
            log: log.clone(),
        }),
        ..(*state.ports).clone()
    });
    let state = Arc::new(state);
    built.app.router = crate::build_router(state.clone(), false);
    built.app.state = state;
    log
}

/// `(label, method, path, body, caller, the calls in order)`. The numbers are what the code does today; the sequence is part of the
/// pin (the account first, then the cluster, then the gate's own reads).
type Request = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Who,
    &'static [&'static str],
);
const REQUESTS: &[Request] = &[
    (
        "sign-in read",
        "GET",
        "/api/auth/me",
        None,
        Who::Viewer,
        &["account_standing"],
    ),
    (
        "cluster list",
        "GET",
        "/api/clusters",
        None,
        Who::Viewer,
        &["account_standing"],
    ),
    (
        "cluster members (a Viewer: member row)",
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
        Who::Viewer,
        &[
            "account_standing",
            "directory.owner",
            "owner",
            "member_role",
        ],
    ),
    (
        "cluster members (an outsider: no member row, so the legacy grant is read too)",
        "GET",
        "/api/clusters/{cluster_id}/members",
        None,
        Who::Outsider,
        &[
            "account_standing",
            "directory.owner",
            "owner",
            "member_role",
            "holds_grant",
        ],
    ),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_checkouts_of_the_directory_pool_a_request_and_a_tick_make_are_counted_and_pinned() {
    assert_clean_environment();
    let _serial = SERIAL.lock().await;
    let mut built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let log = count_the_ports(&mut built);
    // warm: the first request of a user provisions it
    for who in [Who::Viewer, Who::Owner, Who::ClusterAdmin, Who::Admin] {
        call(&built, Some(who), "GET", "/api/auth/me", None).await;
    }
    let mut report = Vec::new();
    let mut mismatches = Vec::new();
    for &(label, method, path, body, who, want) in REQUESTS {
        log.lock().unwrap().clear();
        let response = call(&built, Some(who), method, path, body).await;
        assert!(
            response.status.is_success() || response.status == StatusCode::FORBIDDEN,
            "{label}: {}",
            response.text()
        );
        let calls = log.lock().unwrap().clone();
        report.push(format!("{label}: {} checkouts {calls:?}", calls.len()));
        if calls != want {
            mismatches.push(format!("{label}: {calls:?}, pinned {want:?}"));
        }
    }
    // the watchdog's ticks
    let fixture = built.fixture.as_ref().expect("a fixture");
    let server: Uuid = fixture.id("server_id");
    type Case = (
        &'static str,
        &'static str,
        bool,
        fn(Uuid, AuthContext) -> SessionRecheck,
        &'static [&'static str],
    );
    let cases: [Case; 3] = [
        (
            "tick, platform-admin dashboard",
            "platform_admin_user_id",
            true,
            |_, _| SessionRecheck::PlatformAdmin,
            &["account_standing"],
        ),
        (
            "tick, remote control (cluster Admin: a member, so no grant is read)",
            "admin_user_id",
            false,
            |server, auth| SessionRecheck::RemoteControl {
                server_id: server,
                auth,
            },
            // (eight: the Admin gate asks the owner and the member row twice, once for the membership and once for the role)
            &[
                "account_standing",
                "server_cluster",
                "owner",
                "member_role",
                "owner",
                "member_role",
                "server_paused",
                "server_licences",
            ],
        ),
        (
            "tick, live telemetry (Viewer)",
            "user_id",
            false,
            |server, auth| SessionRecheck::ServerAccess {
                server_id: server,
                auth,
                full_command_lines: None,
            },
            // (four: the tick reads the cluster of the server and then the membership gate's owner and member row; the Viewer is a
            // member, so no grant is read, and the cluster directory's own `owner` is not asked)
            &["account_standing", "server_cluster", "owner", "member_role"],
        ),
    ];
    let state = built.app.state.clone();
    for (label, key, is_admin, recheck, want) in cases {
        let user: Uuid = fixture.id(key);
        let auth = AuthContext {
            user_id: user,
            is_admin,
        };
        log.lock().unwrap().clear();
        let verdict = session_tick(&state, user, &recheck(server, auth)).await;
        let calls = log.lock().unwrap().clone();
        report.push(format!(
            "{label}: {} checkouts {calls:?} -> {verdict:?}",
            calls.len()
        ));
        if calls != want {
            mismatches.push(format!("{label}: {calls:?}, pinned {want:?}"));
        }
    }
    for line in &report {
        eprintln!("pg2c3 checkouts | {line}");
    }
    assert!(
        mismatches.is_empty(),
        "a request or a tick makes other checkouts of the directory pool than the ones pinned: {mismatches:#?}"
    );
}
