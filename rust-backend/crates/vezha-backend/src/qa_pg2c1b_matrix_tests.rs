//! VEZHA-35 PG2c-1b, independent QA: the gate x scenario x failure-class matrix (plain tier: no database).
//!
//! The author's tests script a handful of failing reads per gate. This module is exhaustive instead and states ONE metamorphic
//! property of every gate of the platform that decides from the access port:
//!
//! * the SELECTOR names one read of the port: `(method, occurrence)` (the first `owner`, the second `owner`, the first
//!   `member_role`, `holds_grant`, `server_cluster`, `directory.owner`);
//! * for every gate, every caller scenario and every failure class, the read the selector names is made to FAIL;
//! * when the gate never makes that read (it decided before it), the answer must be EXACTLY the healthy answer (a failure of a
//!   read nobody asked cannot change a decision); when it does make it, the answer must be the failure of the request: 503
//!   `0x00090001` for `Unavailable`, `Overloaded`, `LockNotAvailable` and `Retryable`, the route's fixed 500 for any other class,
//!   NEVER an allow and NEVER a refusal (403 / 404), and the text of the answer never carries the text of the failure;
//! * for one selector and one gate, every scenario that reaches it gets the SAME failure (status, code, text, `Retry-After`):
//!   the failure of a read is no oracle for who the caller is (member, outsider, owner, grant holder, platform admin).
//!
//! The table of outcomes is printed (`--nocapture`) in one stable format so that the same test can be run on another tree and the
//! two transcripts diffed (`QA_MATRIX_OUT=<file>` writes it): that is how the old tree (`b769d566`, where a failed read of a request
//! gate was "no access") and this one are compared.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterDirectory, ClusterOwner, Ports, RepoError};
use vezha_domain::access::{OwnerState, cluster_role_rank};

use crate::AppState;
use crate::http::access::*;
use crate::http::auth_support::AuthContext;
use crate::http::telemetry_live::caller_sees_full_command_lines;

const OWNER: Uuid = Uuid::from_u128(0xA0);
const CALLER: Uuid = Uuid::from_u128(0xC0);
const CLUSTER: Uuid = Uuid::from_u128(0xCC);
const SERVER: Uuid = Uuid::from_u128(0x5E);

/// What the healthy port answers.
#[derive(Clone)]
struct Facts {
    owner: Option<ClusterOwner>,
    member: Option<String>,
    grant: bool,
    server: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Selector {
    method: &'static str,
    occurrence: usize,
}

/// One port for the whole test, armed again for every case (one `AppState`: a state per case would bind a stub on a loopback port each
/// time and run out of them).
struct Port {
    armed: Mutex<Armed>,
    seen: Mutex<BTreeMap<&'static str, usize>>,
    trace: Mutex<Vec<String>>,
    reached: Mutex<bool>,
}

struct Armed {
    facts: Facts,
    fail: Option<(Selector, RepoError)>,
}

impl Port {
    fn new() -> Arc<Port> {
        Arc::new(Port {
            armed: Mutex::new(Armed {
                facts: Facts {
                    owner: None,
                    member: None,
                    grant: false,
                    server: None,
                },
                fail: None,
            }),
            seen: Mutex::default(),
            trace: Mutex::default(),
            reached: Mutex::new(false),
        })
    }

    /// The facts of the next case and the read that fails in it; the counters start over.
    fn arm(&self, facts: Facts, fail: Option<(Selector, RepoError)>) {
        *self.armed.lock().unwrap() = Armed { facts, fail };
        self.seen.lock().unwrap().clear();
        self.trace.lock().unwrap().clear();
        *self.reached.lock().unwrap() = false;
    }

    /// `Some(failure)` when this very call is the one the selector names.
    fn hit(&self, method: &'static str) -> Option<RepoError> {
        let occurrence = {
            let mut seen = self.seen.lock().unwrap();
            let n = seen.entry(method).or_default();
            *n += 1;
            *n
        };
        self.trace
            .lock()
            .unwrap()
            .push(format!("{method}#{occurrence}"));
        match &self.armed.lock().unwrap().fail {
            Some((sel, err)) if sel.method == method && sel.occurrence == occurrence => {
                *self.reached.lock().unwrap() = true;
                Some(err.clone())
            }
            _ => None,
        }
    }

    fn facts(&self) -> Facts {
        self.armed.lock().unwrap().facts.clone()
    }
}

#[tonic::async_trait]
impl ClusterAccess for Port {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        if let Some(err) = self.hit("owner") {
            return Err(err);
        }
        Ok(self.facts().owner)
    }
    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        if let Some(err) = self.hit("member_role") {
            return Err(err);
        }
        Ok(self.facts().member)
    }
    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        if let Some(err) = self.hit("holds_grant") {
            return Err(err);
        }
        Ok(self.facts().grant)
    }
    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        if let Some(err) = self.hit("server_cluster") {
            return Err(err);
        }
        Ok(self.facts().server)
    }
    // (PG2c-2: the facts of the licence gates are not in this matrix's scenarios: they are answered, and failed by name, in
    // `pg2c2_read_failure_tests`)
    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        Ok(Some(false))
    }
    async fn server_licences(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_domain::policy::LicenceFacts>, RepoError> {
        Ok(None)
    }
    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        Ok(None)
    }
    async fn account_standing(
        &self,
        _user: Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
        Ok(None)
    }
}

#[tonic::async_trait]
impl ClusterDirectory for Port {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        if let Some(err) = self.hit("directory.owner") {
            return Err(err);
        }
        Ok(self.facts().owner.as_ref().map(|o| o.id))
    }
    async fn server_owner(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_application::ServerOwner>, RepoError> {
        Ok(None)
    }
}

async fn state_over(port: Arc<Port>) -> Arc<AppState> {
    let app = crate::http_harness::TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.ports = Arc::new(Ports {
        cluster_access: port.clone(),
        clusters: port,
        ..(*state.ports).clone()
    });
    Arc::new(state)
}

/// The answer of a gate, normalised.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Out {
    /// The caller is in. The text names what the gate returned.
    Allowed(String),
    /// 403 / 404 / anything that is a decision about the caller.
    Refused {
        status: u16,
        code: u64,
        text: String,
    },
    /// 503 / 500: the failure of the request.
    Failed {
        status: u16,
        code: u64,
        text: String,
        retry_after: Option<u64>,
    },
}

fn out_err(e: crate::http::api_error::ApiError) -> Out {
    let status = e.status.as_u16();
    if e.status == StatusCode::SERVICE_UNAVAILABLE || e.status == StatusCode::INTERNAL_SERVER_ERROR
    {
        Out::Failed {
            status,
            code: e.code,
            retry_after: e.retry_after_secs(),
            text: e.message,
        }
    } else {
        Out::Refused {
            status,
            code: e.code,
            text: e.message,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Gate {
    Access,
    Admin,
    Manager,
    ContainerLogs,
    ForensicsWrite,
    ForensicsRead,
    IntegrityAdmin,
    RoleAllows,
    RoleRank,
    FullCommandLines,
    Membership,
    ClusterAccessDb,
    MemberRoleDb,
    CallerRankDb,
    HiddenDb,
    ServerLookup,
    ServerInPathCluster,
}

const GATES: &[Gate] = &[
    Gate::Access,
    Gate::Admin,
    Gate::Manager,
    Gate::ContainerLogs,
    Gate::ForensicsWrite,
    Gate::ForensicsRead,
    Gate::IntegrityAdmin,
    Gate::RoleAllows,
    Gate::RoleRank,
    Gate::FullCommandLines,
    Gate::Membership,
    Gate::ClusterAccessDb,
    Gate::MemberRoleDb,
    Gate::CallerRankDb,
    Gate::HiddenDb,
    Gate::ServerLookup,
    Gate::ServerInPathCluster,
];

async fn run_gate(gate: Gate, state: &AppState, auth: &AuthContext) -> Out {
    match gate {
        Gate::Access => match verify_server_access(state, SERVER, auth).await {
            Ok(c) => Out::Allowed(format!("cluster {c}")),
            Err(e) => out_err(e),
        },
        Gate::Admin => unit(verify_server_admin_access(state, SERVER, auth).await),
        Gate::Manager => unit(verify_server_manager_access(state, SERVER, auth).await),
        Gate::ContainerLogs => unit(verify_server_container_logs_access(state, SERVER, auth).await),
        Gate::ForensicsWrite => {
            unit(verify_server_forensics_write_access(state, SERVER, auth).await)
        }
        Gate::ForensicsRead => unit(verify_server_forensics_read_access(state, SERVER, auth).await),
        Gate::IntegrityAdmin => {
            unit(verify_server_integrity_admin_access(state, SERVER, auth).await)
        }
        Gate::RoleAllows => {
            match server_role_allows(state, SERVER, auth, cluster_role_rank("Admin")).await {
                Ok((_, allowed)) => Out::Allowed(format!("allows={allowed}")),
                Err(e) => out_err(e),
            }
        }
        Gate::RoleRank => match server_role_rank(state, SERVER, auth).await {
            Ok((_, rank)) => Out::Allowed(format!("rank={rank}")),
            Err(e) => out_err(e),
        },
        Gate::FullCommandLines => match caller_sees_full_command_lines(state, SERVER, auth).await {
            Ok(full) => Out::Allowed(format!("full={full}")),
            Err(e) => out_err(e),
        },
        Gate::Membership => match has_cluster_membership(state, CLUSTER, auth).await {
            Ok(b) => Out::Allowed(format!("member={b}")),
            Err(e) => out_err(e),
        },
        Gate::ClusterAccessDb => match has_cluster_access_db(state, CLUSTER, OWNER, auth).await {
            Ok(b) => Out::Allowed(format!("access={b}")),
            Err(e) => out_err(e),
        },
        Gate::MemberRoleDb => match get_member_role_db(state, CLUSTER, OWNER, auth).await {
            Ok(r) => Out::Allowed(format!("role={r:?}")),
            Err(e) => out_err(e),
        },
        Gate::CallerRankDb => match get_caller_cluster_role_db(state, CLUSTER, auth).await {
            Ok(r) => Out::Allowed(format!("rank={r:?}")),
            Err(e) => out_err(e),
        },
        Gate::HiddenDb => match cluster_hidden_from_caller_db(state, CLUSTER, auth).await {
            Ok(b) => Out::Allowed(format!("hidden={b}")),
            Err(e) => out_err(e),
        },
        Gate::ServerLookup => match lookup_server_cluster(state, SERVER, None).await {
            Ok(c) => Out::Allowed(format!("cluster {c}")),
            Err(e) => out_err(e),
        },
        Gate::ServerInPathCluster => {
            match require_server_in_path_cluster(state, &CLUSTER.to_string(), SERVER).await {
                Ok(c) => Out::Allowed(format!("cluster {c}")),
                Err(e) => out_err(e),
            }
        }
    }
}

fn unit(result: Result<Uuid, crate::http::api_error::ApiError>) -> Out {
    match result {
        Ok(c) => Out::Allowed(format!("cluster {c}")),
        Err(e) => out_err(e),
    }
}

struct Scenario {
    name: &'static str,
    facts: Facts,
    is_admin: bool,
    caller: Uuid,
}

fn active_owner() -> Option<ClusterOwner> {
    Some(ClusterOwner {
        id: OWNER,
        state: OwnerState::Active,
    })
}

fn scenarios() -> Vec<Scenario> {
    let base = Facts {
        owner: active_owner(),
        member: None,
        grant: false,
        server: Some(CLUSTER),
    };
    let mut v = Vec::new();
    let mut add = |name, facts: Facts, is_admin: bool, caller: Uuid| {
        v.push(Scenario {
            name,
            facts,
            is_admin,
            caller,
        })
    };
    add("platform-admin", base.clone(), true, CALLER);
    add("owner", base.clone(), false, OWNER);
    for role in ["Owner", "Admin", "Manager", "Viewer", "Bogus"] {
        add(
            match role {
                "Owner" => "member-Owner",
                "Admin" => "member-Admin",
                "Manager" => "member-Manager",
                "Viewer" => "member-Viewer",
                _ => "member-unknown-role",
            },
            Facts {
                member: Some(role.to_string()),
                ..base.clone()
            },
            false,
            CALLER,
        );
    }
    add(
        "grant-holder",
        Facts {
            grant: true,
            ..base.clone()
        },
        false,
        CALLER,
    );
    add("outsider", base.clone(), false, CALLER);
    add(
        "member-of-deleted-owner-cluster",
        Facts {
            owner: Some(ClusterOwner {
                id: OWNER,
                state: OwnerState::Deleted,
            }),
            member: Some("Admin".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "platform-admin-deleted-owner",
        Facts {
            owner: Some(ClusterOwner {
                id: OWNER,
                state: OwnerState::Deleted,
            }),
            ..base.clone()
        },
        true,
        CALLER,
    );
    add(
        "member-blocked-owner",
        Facts {
            owner: Some(ClusterOwner {
                id: OWNER,
                state: OwnerState::Blocked,
            }),
            member: Some("Viewer".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "cluster-row-missing-member-row-present",
        Facts {
            owner: None,
            member: Some("Admin".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "server-missing",
        Facts {
            server: None,
            member: Some("Admin".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    v
}

fn failures() -> Vec<(&'static str, RepoError, bool)> {
    // (name, error, is the pool's 503)
    const SECRET: &str =
        "SECRET-DETAIL sqlstate 42P01 relation \"cluster_members\" password=hunter2";
    vec![
        ("Unavailable", RepoError::Unavailable(SECRET.into()), true),
        ("Overloaded", RepoError::Overloaded, true),
        ("LockNotAvailable", RepoError::LockNotAvailable, true),
        ("Retryable", RepoError::Retryable, true),
        ("Timeout", RepoError::Timeout, false),
        ("ConnectionLost", RepoError::ConnectionLost, true),
        ("Internal", RepoError::Internal(SECRET.into()), false),
        (
            "NotNull",
            RepoError::NotNull {
                column: Some("role".into()),
            },
            false,
        ),
        (
            "Reference",
            RepoError::Reference {
                constraint: Some(SECRET.into()),
            },
            false,
        ),
        (
            "Conflict",
            RepoError::Conflict {
                constraint: Some(SECRET.into()),
            },
            false,
        ),
    ]
}

fn selectors() -> Vec<Selector> {
    let mut v = Vec::new();
    for (method, n) in [
        ("owner", 3),
        ("member_role", 2),
        ("holds_grant", 2),
        ("server_cluster", 2),
        ("directory.owner", 1),
    ] {
        for occurrence in 1..=n {
            v.push(Selector { method, occurrence });
        }
    }
    v
}

fn describe(out: &Out) -> String {
    match out {
        Out::Allowed(d) => format!("ALLOW({d})"),
        Out::Refused { status, code, text } => format!("REFUSE({status} 0x{code:08X} {text})"),
        Out::Failed {
            status,
            code,
            text,
            retry_after,
        } => format!("FAIL({status} 0x{code:08X} {text} retry={retry_after:?})"),
    }
}

#[tokio::test]
async fn qa_every_gate_fails_closed_for_every_scenario_selector_and_failure_class() {
    let mut transcript = String::new();
    let mut checked = 0usize;
    let mut reached_failures = 0usize;
    let mut violations: Vec<String> = Vec::new();
    // (gate, selector, failure) -> the distinct failure answers of the scenarios that reached it
    let mut bodies: BTreeMap<String, BTreeMap<String, Vec<&'static str>>> = BTreeMap::new();

    let port = Port::new();
    let state = state_over(port.clone()).await;
    for gate in GATES {
        for scenario in scenarios() {
            let auth = AuthContext {
                user_id: scenario.caller,
                is_admin: scenario.is_admin,
            };
            // the healthy answer and the reads it makes
            port.arm(scenario.facts.clone(), None);
            let healthy = run_gate(*gate, &state, &auth).await;
            let healthy_trace = port.trace.lock().unwrap().clone();
            transcript.push_str(&format!(
                "{gate:?} | {} | healthy | {} | reads {:?}\n",
                scenario.name,
                describe(&healthy),
                healthy_trace
            ));
            for selector in selectors() {
                for (fname, err, pool_503) in failures() {
                    port.arm(scenario.facts.clone(), Some((selector.clone(), err)));
                    let got = run_gate(*gate, &state, &auth).await;
                    let reached = *port.reached.lock().unwrap();
                    checked += 1;
                    let key = format!(
                        "{gate:?} | {} | {}#{} | {fname}",
                        scenario.name, selector.method, selector.occurrence
                    );
                    transcript
                        .push_str(&format!("{key} | reached={reached} | {}\n", describe(&got)));
                    if !reached {
                        if got != healthy {
                            violations.push(format!(
                                "{key}: the failed read was never made, yet the answer changed: healthy {} got {}",
                                describe(&healthy),
                                describe(&got)
                            ));
                        }
                        continue;
                    }
                    reached_failures += 1;
                    match &got {
                        Out::Failed {
                            status,
                            code,
                            text,
                            retry_after,
                        } => {
                            // the class decides 503 / 500
                            let want503 = pool_503;
                            if want503
                                && (*status != 503 || *code != 0x00090001 || retry_after.is_none())
                            {
                                violations.push(format!(
                                    "{key}: a retryable class must be the pool's 503 0x00090001 with Retry-After, got {}",
                                    describe(&got)
                                ));
                            }
                            if !want503 && *status != 500 {
                                violations.push(format!(
                                    "{key}: a non-retryable class must be a 500, got {}",
                                    describe(&got)
                                ));
                            }
                            if text.contains("SECRET")
                                || text.contains("hunter2")
                                || text.contains("42P01")
                            {
                                violations.push(format!(
                                    "{key}: the failure text leaked into the answer: {text}"
                                ));
                            }
                            bodies
                                .entry(format!(
                                    "{gate:?} | {}#{} | {fname}",
                                    selector.method, selector.occurrence
                                ))
                                .or_default()
                                .entry(describe(&got))
                                .or_default()
                                .push(scenario.name);
                        }
                        other => violations.push(format!(
                            "{key}: a failed read must be the failure of the request, got {}",
                            describe(other)
                        )),
                    }
                }
            }
        }
    }

    // no oracle: for one gate, one read and one class, every scenario that reached it got the same answer. The gates differ in their
    // own fixed 500 text (the role ladder names its helper), so equality is checked within a (gate, selector, class).
    for (key, answers) in &bodies {
        if answers.len() > 1 {
            violations.push(format!(
                "{key}: scenarios got different failure answers: {answers:?}"
            ));
        }
    }

    if let Ok(path) = std::env::var("QA_MATRIX_OUT") {
        std::fs::write(&path, &transcript).expect("write the transcript");
    }
    println!(
        "qa matrix: {checked} injected failures, {reached_failures} reached a failing read, {} violations",
        violations.len()
    );
    assert!(checked > 5000, "the matrix ran {checked} cases");
    assert!(
        reached_failures > 1000,
        "only {reached_failures} cases reached the failing read"
    );
    assert!(
        violations.is_empty(),
        "{} violations:\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// A read that PANICS is not swallowed anywhere: the gate's future unwinds, it never resolves to a decision.
#[tokio::test]
async fn qa_a_panic_in_a_gate_read_is_never_a_decision() {
    use futures_util::FutureExt;
    struct Panicking(usize, Mutex<usize>);
    fn tick(p: &Panicking) {
        let mut n = p.1.lock().unwrap();
        *n += 1;
        if *n == p.0 {
            drop(n);
            panic!("injected panic in a gate read");
        }
    }
    #[tonic::async_trait]
    impl ClusterAccess for Panicking {
        async fn owner(&self, _c: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
            tick(self);
            Ok(active_owner())
        }
        async fn member_role(&self, _c: Uuid, _u: Uuid) -> Result<Option<String>, RepoError> {
            tick(self);
            Ok(None)
        }
        async fn holds_grant(&self, _c: Uuid, _u: Uuid) -> Result<bool, RepoError> {
            tick(self);
            Ok(false)
        }
        async fn server_cluster(&self, _s: Uuid) -> Result<Option<Uuid>, RepoError> {
            tick(self);
            Ok(Some(CLUSTER))
        }
        async fn server_paused(&self, _s: Uuid) -> Result<Option<bool>, RepoError> {
            tick(self);
            Ok(Some(false))
        }
        async fn server_licences(
            &self,
            _s: Uuid,
        ) -> Result<Option<vezha_domain::policy::LicenceFacts>, RepoError> {
            tick(self);
            Ok(None)
        }
        async fn licence_of_server_owner(
            &self,
            _s: Uuid,
            _l: Uuid,
        ) -> Result<Option<bool>, RepoError> {
            tick(self);
            Ok(None)
        }
        async fn account_standing(
            &self,
            _u: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
            tick(self);
            Ok(None)
        }
    }
    #[tonic::async_trait]
    impl ClusterDirectory for Panicking {
        async fn owner(&self, _c: Uuid) -> Result<Option<Uuid>, RepoError> {
            Ok(Some(OWNER))
        }
        async fn server_owner(
            &self,
            _s: Uuid,
        ) -> Result<Option<vezha_application::ServerOwner>, RepoError> {
            Ok(None)
        }
    }
    let auth = AuthContext {
        user_id: CALLER,
        is_admin: false,
    };
    // an outsider reads 1 server_cluster, 2 owner, 3 member_role, 4 holds_grant (the ladder starts over for the role gates)
    for gate in [
        Gate::Access,
        Gate::Admin,
        Gate::RoleAllows,
        Gate::FullCommandLines,
        Gate::Membership,
    ] {
        for at in 1..=4usize {
            let port = Arc::new(Panicking(at, Mutex::new(0)));
            let state = state_over_panicking(port.clone()).await;
            let got = std::panic::AssertUnwindSafe(run_gate(gate, &state, &auth))
                .catch_unwind()
                .await;
            let made = *port.1.lock().unwrap();
            if made >= at {
                assert!(
                    got.is_err(),
                    "{gate:?}: a panic at read {at} must unwind, got {got:?}"
                );
            }
        }
    }
    async fn state_over_panicking(port: Arc<Panicking>) -> Arc<AppState> {
        let app = crate::http_harness::TestApp::unconnected().await;
        let mut state = (*app.state).clone();
        state.ports = Arc::new(Ports {
            cluster_access: port.clone(),
            clusters: port,
            ..(*state.ports).clone()
        });
        Arc::new(state)
    }
    let _ = VecDeque::<u8>::new();
}
