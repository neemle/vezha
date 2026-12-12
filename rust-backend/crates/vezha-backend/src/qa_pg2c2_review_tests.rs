//! VEZHA-35 PG2c-2, independent QA: the gate x scenario x read x failure-class matrix of the NEW reads (plain tier: no database).
//!
//! `qa_pg2c1b_matrix_tests` stated one metamorphic property of the gates that decide from the access port and said in its own header that
//! the facts of the licence gates were "not in this matrix's scenarios". PG2c-2 moved those gates (and the owner reads, and the admin
//! gate of the server routes, which lost its connection parameter and can now be called with no database) behind the port. This module
//! states the SAME property for them, over EVERY read of the port (the three old and the three new methods of the access port and
//! both of the cluster directory, the first three occurrences of each: a read that fails LATE, after an earlier read of the same
//! method answered, is a read of its own) and for 13 kinds of failure: the ten classes of a failed read, `NotWired`, a read that PANICS
//! and a read that never answers (the request is cancelled):
//!
//! * when the gate never makes the failed read the answer is EXACTLY the healthy answer (a failure of a read nobody asked cannot change
//!   a decision);
//! * when it makes it, the answer is the failure of the request (503 or 500), NEVER an allow and NEVER a refusal (403 / 404: a
//!   refusal that leaks existence), for every class; a panic is a panic and a cancelled request decides nothing (never `Ok`);
//! * for one gate, one read and one class, every caller scenario that reaches the read gets the SAME failure (status, code, text,
//!   `Retry-After`): the failure of a read is no oracle for who the caller is, which server exists, who owns the licence;
//! * the text of a failure never carries the text of the failed read, and a transient class (a pool that refused, a lock, a unit to run
//!   again, a connection cut under a READ) answers a 503 with a `Retry-After` of at least one second on every gate that does not decide
//!   by a fixed text of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::FutureExt;
use uuid::Uuid;
use vezha_application::{
    ClusterAccess, ClusterDirectory, ClusterOwner, Ports, RepoError, ServerOwner,
};
use vezha_domain::access::OwnerState;
use vezha_domain::datetime;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::LicenceFacts;

use crate::AppState;
use crate::http::access::{require_license_of_cluster_owner_db, require_server_cluster_admin_db};
use crate::http::api_error::ApiError;
use crate::http::auth_support::AuthContext;
use crate::http::licences::customer_of_server;
use crate::http::server_ops::{require_integrity_license, require_total_license};
use crate::http::ws::require_remote_session_allowed;

const OWNER: Uuid = Uuid::from_u128(0xA0);
const CALLER: Uuid = Uuid::from_u128(0xC0);
const CLUSTER: Uuid = Uuid::from_u128(0xCC);
const FOREIGN: Uuid = Uuid::from_u128(0xCD);
const SERVER: Uuid = Uuid::from_u128(0x5E);
const LICENCE: Uuid = Uuid::from_u128(0x11);

/// What the healthy port answers.
#[derive(Clone)]
struct Facts {
    owner: Option<ClusterOwner>,
    member: Option<String>,
    grant: bool,
    server: Option<Uuid>,
    paused: Option<bool>,
    licences: Option<LicenceFacts>,
    owned: Option<bool>,
    server_owner: Option<ServerOwner>,
}

/// How a read fails.
#[derive(Clone, Debug)]
enum Fault {
    Fails(RepoError),
    Panics,
    Hangs,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Selector {
    method: &'static str,
    occurrence: usize,
}

struct Armed {
    facts: Facts,
    fail: Option<(Selector, Fault)>,
}

struct Port {
    armed: Mutex<Armed>,
    seen: Mutex<BTreeMap<&'static str, usize>>,
    reached: Mutex<bool>,
}

impl Port {
    fn new() -> Arc<Port> {
        Arc::new(Port {
            armed: Mutex::new(Armed {
                facts: healthy_facts(),
                fail: None,
            }),
            seen: Mutex::default(),
            reached: Mutex::new(false),
        })
    }

    fn arm(&self, facts: Facts, fail: Option<(Selector, Fault)>) {
        *self.armed.lock().unwrap() = Armed { facts, fail };
        self.seen.lock().unwrap().clear();
        *self.reached.lock().unwrap() = false;
    }

    fn reached(&self) -> bool {
        *self.reached.lock().unwrap()
    }

    /// `Some(fault)` when this very call is the one the selector names.
    fn hit(&self, method: &'static str) -> Option<Fault> {
        let occurrence = {
            let mut seen = self.seen.lock().unwrap();
            let n = seen.entry(method).or_default();
            *n += 1;
            *n
        };
        match &self.armed.lock().unwrap().fail {
            Some((sel, fault)) if sel.method == method && sel.occurrence == occurrence => {
                *self.reached.lock().unwrap() = true;
                Some(fault.clone())
            }
            _ => None,
        }
    }

    fn facts(&self) -> Facts {
        self.armed.lock().unwrap().facts.clone()
    }

    /// The read named `method`: the fault the selector gives it, or the healthy answer `ok` makes of the facts.
    async fn read<T>(
        &self,
        method: &'static str,
        ok: impl FnOnce(Facts) -> T,
    ) -> Result<T, RepoError> {
        match self.hit(method) {
            Some(Fault::Fails(err)) => Err(err),
            Some(Fault::Panics) => panic!("{method}: the read panics"),
            Some(Fault::Hangs) => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            None => Ok(ok(self.facts())),
        }
    }
}

#[tonic::async_trait]
impl ClusterAccess for Port {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        self.read("owner", |f| f.owner).await
    }
    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        self.read("member_role", |f| f.member).await
    }
    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        self.read("holds_grant", |f| f.grant).await
    }
    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.read("server_cluster", |f| f.server).await
    }
    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        self.read("server_paused", |f| f.paused).await
    }
    async fn server_licences(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        self.read("server_licences", |f| f.licences).await
    }
    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        self.read("licence_of_server_owner", |f| f.owned).await
    }
    async fn account_standing(
        &self,
        _user: Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
        // (the gates of this matrix read no account: the standing of PG2c-3 has its own matrix)
        Ok(None)
    }
}

#[tonic::async_trait]
impl ClusterDirectory for Port {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.read("directory.owner", |f| f.owner.map(|o| o.id))
            .await
    }
    async fn server_owner(&self, _server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        self.read("directory.server_owner", |f| f.server_owner)
            .await
    }
}

fn day(text: &str) -> datetime::Day {
    datetime::parse_day(text).expect("a day")
}

fn assignment(level: &str, end: &str) -> Assignment {
    Assignment {
        level: level.into(),
        start_date: day("2020-01-01"),
        end_date: day(end),
        is_active: true,
        paused: false,
        deleted: false,
        activates_at: day("2020-01-01"),
        deactivated: false,
    }
}

fn facts_of(assignments: Vec<Assignment>) -> LicenceFacts {
    LicenceFacts {
        judged_on: day("2026-12-02"),
        assignments,
    }
}

fn active_owner() -> Option<ClusterOwner> {
    Some(ClusterOwner {
        id: OWNER,
        state: OwnerState::Active,
    })
}

fn healthy_facts() -> Facts {
    Facts {
        owner: active_owner(),
        member: None,
        grant: false,
        server: Some(CLUSTER),
        paused: Some(false),
        licences: Some(facts_of(vec![assignment("Total", "2099-12-31")])),
        owned: Some(true),
        server_owner: Some(ServerOwner {
            cluster: CLUSTER,
            owner: OWNER,
        }),
    }
}

struct Scenario {
    name: &'static str,
    facts: Facts,
    is_admin: bool,
    caller: Uuid,
}

fn scenarios() -> Vec<Scenario> {
    let base = healthy_facts();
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
    add(
        "member-Admin",
        Facts {
            member: Some("Admin".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "member-Manager",
        Facts {
            member: Some("Manager".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "member-Viewer",
        Facts {
            member: Some("Viewer".into()),
            ..base.clone()
        },
        false,
        CALLER,
    );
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
        "admin-of-a-paused-server",
        Facts {
            member: Some("Admin".into()),
            paused: Some(true),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-no-licence",
        Facts {
            member: Some("Admin".into()),
            licences: None,
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-expired-licence",
        Facts {
            member: Some("Admin".into()),
            licences: Some(facts_of(vec![assignment("Total", "2021-01-01")])),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-level-360",
        Facts {
            member: Some("Admin".into()),
            licences: Some(facts_of(vec![assignment("360", "2099-12-31")])),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-licence-not-the-owners",
        Facts {
            member: Some("Admin".into()),
            owned: Some(false),
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-licence-unknown",
        Facts {
            member: Some("Admin".into()),
            owned: None,
            ..base.clone()
        },
        false,
        CALLER,
    );
    add(
        "admin-server-unknown",
        Facts {
            member: Some("Admin".into()),
            server: None,
            paused: None,
            licences: None,
            owned: None,
            server_owner: None,
            ..base.clone()
        },
        false,
        CALLER,
    );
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
    v
}

/// The answer of a gate, normalised.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Out {
    Allowed(String),
    Refused {
        status: u16,
        code: u64,
    },
    Failed {
        status: u16,
        code: u64,
        text: String,
        retry_after: Option<u64>,
    },
    Panicked,
    NoDecision,
}

fn out_err(e: ApiError) -> Out {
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
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Gate {
    RemoteSession,
    Total,
    IntegrityNonAdmin,
    IntegrityAdminExempt,
    LicenceOwnership,
    CustomerOfServer,
    ServerAdmin,
    ServerAdminForeignPath,
}

const GATES: &[Gate] = &[
    Gate::RemoteSession,
    Gate::Total,
    Gate::IntegrityNonAdmin,
    Gate::IntegrityAdminExempt,
    Gate::LicenceOwnership,
    Gate::CustomerOfServer,
    Gate::ServerAdmin,
    Gate::ServerAdminForeignPath,
];

/// Gates that decide by a fixed text of their own for every failure that is not a refused checkout.
fn fixed_text_gate(gate: Gate) -> bool {
    matches!(
        gate,
        Gate::RemoteSession | Gate::Total | Gate::IntegrityNonAdmin | Gate::IntegrityAdminExempt
    )
}

fn run_gate(
    gate: Gate,
    state: Arc<AppState>,
    auth: AuthContext,
) -> Pin<Box<dyn Future<Output = Out> + Send>> {
    Box::pin(async move {
        match gate {
            Gate::RemoteSession => unit_ok(require_remote_session_allowed(&state, SERVER).await),
            Gate::Total => unit_ok(require_total_license(&state, SERVER).await),
            Gate::IntegrityNonAdmin | Gate::IntegrityAdminExempt => {
                unit_ok(require_integrity_license(&state, SERVER, &auth).await)
            }
            Gate::LicenceOwnership => {
                unit_ok(require_license_of_cluster_owner_db(&state, SERVER, LICENCE, &auth).await)
            }
            Gate::CustomerOfServer => match customer_of_server(&state, SERVER).await {
                Ok(c) => Out::Allowed(format!("customer {c}")),
                Err(e) => out_err(e),
            },
            Gate::ServerAdmin => {
                match require_server_cluster_admin_db(
                    &state,
                    Some(&CLUSTER.to_string()),
                    SERVER,
                    &auth,
                )
                .await
                {
                    Ok(c) => Out::Allowed(format!("cluster {c}")),
                    Err(e) => out_err(e),
                }
            }
            Gate::ServerAdminForeignPath => {
                match require_server_cluster_admin_db(
                    &state,
                    Some(&FOREIGN.to_string()),
                    SERVER,
                    &auth,
                )
                .await
                {
                    Ok(c) => Out::Allowed(format!("cluster {c}")),
                    Err(e) => out_err(e),
                }
            }
        }
    })
}

fn unit_ok(result: Result<(), ApiError>) -> Out {
    match result {
        Ok(()) => Out::Allowed("ok".into()),
        Err(e) => out_err(e),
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

/// The gate, made once with the caller's facts and the fault, answered as a value: a panic is caught, a read that never answers is
/// cancelled by a bound.
async fn answer(
    port: &Port,
    state: &Arc<AppState>,
    gate: Gate,
    scenario: &Scenario,
    fail: Option<(Selector, Fault)>,
) -> (Out, bool) {
    let fail_copy = fail.clone();
    port.arm(scenario.facts.clone(), fail);
    let auth = AuthContext {
        user_id: scenario.caller,
        is_admin: scenario.is_admin
            && !matches!(gate, Gate::IntegrityNonAdmin | Gate::LicenceOwnership),
    };
    // (the integrity gate's non-admin variant and the ownership gate are asked as a non-admin too: the exemption of an admin reads
    // nothing, which is its own variant above)
    let auth = if matches!(gate, Gate::LicenceOwnership) {
        AuthContext {
            is_admin: scenario.is_admin,
            ..auth
        }
    } else {
        auth
    };
    let fut = AssertUnwindSafe(run_gate(gate, state.clone(), auth)).catch_unwind();
    // (a read that never answers is cancelled after 20 ms; every other case has 10 s, which no gate without I/O needs)
    let bound = match &fail_copy {
        Some((_, Fault::Hangs)) => Duration::from_millis(20),
        _ => Duration::from_secs(10),
    };
    let out = match tokio::time::timeout(bound, fut).await {
        Err(_elapsed) => Out::NoDecision,
        Ok(Err(_panic)) => Out::Panicked,
        Ok(Ok(out)) => out,
    };
    (out, port.reached())
}

fn classes() -> Vec<(&'static str, Fault)> {
    let c = |name, e: RepoError| (name, Fault::Fails(e));
    vec![
        c("Unavailable", RepoError::Unavailable("pool full".into())),
        c("Overloaded", RepoError::Overloaded),
        c("LockNotAvailable", RepoError::LockNotAvailable),
        c("Retryable", RepoError::Retryable),
        c("Timeout", RepoError::Timeout),
        c("ConnectionLost", RepoError::ConnectionLost),
        c(
            "Internal",
            RepoError::Internal("sqlstate 42703: column \"secret_column\" does not exist".into()),
        ),
        c(
            "NotNull",
            RepoError::NotNull {
                column: Some("secret_column".into()),
            },
        ),
        c(
            "Reference",
            RepoError::Reference {
                constraint: Some("secret_constraint".into()),
            },
        ),
        c(
            "Conflict",
            RepoError::Conflict {
                constraint: Some("secret_constraint".into()),
            },
        ),
        c(
            "NotWired",
            RepoError::NotWired(vezha_application::NotWired {
                port: "cluster_access",
                operation: "secret_operation",
            }),
        ),
        ("Panics", Fault::Panics),
        ("Hangs", Fault::Hangs),
    ]
}

const METHODS: &[&str] = &[
    "owner",
    "member_role",
    "holds_grant",
    "server_cluster",
    "server_paused",
    "server_licences",
    "licence_of_server_owner",
    "directory.owner",
    "directory.server_owner",
];

/// What a gate decides for a scenario when nothing fails (`None`: not pinned here).
#[derive(Clone, Copy, Debug)]
enum Expect {
    Allowed,
    Refused(u16),
}

/// The decision table of the new gates. The facts of every scenario are in [`scenarios`]; the judgement of the licence is the domain's
/// (any licence in force opens a tunnel; only Total passes the Total gate and the integrity gate, which exempts a platform admin).
fn expected(gate: Gate, scenario: &str) -> Option<Expect> {
    use Expect::{Allowed, Refused};
    let total_gate = |scenario: &str| match scenario {
        "admin-no-licence"
        | "admin-expired-licence"
        | "admin-level-360"
        | "admin-server-unknown" => Some(Refused(403)),
        _ => Some(Allowed),
    };
    match gate {
        Gate::RemoteSession => match scenario {
            "admin-of-a-paused-server" | "admin-no-licence" | "admin-expired-licence" => {
                Some(Refused(403))
            }
            "admin-server-unknown" => Some(Refused(404)),
            _ => Some(Allowed),
        },
        Gate::Total | Gate::IntegrityNonAdmin => total_gate(scenario),
        Gate::IntegrityAdminExempt => {
            if scenario == "platform-admin" {
                Some(Allowed)
            } else {
                total_gate(scenario)
            }
        }
        Gate::LicenceOwnership => match scenario {
            "platform-admin" => Some(Allowed),
            "admin-licence-not-the-owners" | "admin-licence-unknown" | "admin-server-unknown" => {
                Some(Refused(404))
            }
            "owner" | "member-Admin" | "member-Viewer" | "outsider" => Some(Allowed),
            _ => None,
        },
        Gate::CustomerOfServer => match scenario {
            "admin-server-unknown" => Some(Refused(404)),
            _ => Some(Allowed),
        },
        Gate::ServerAdmin => match scenario {
            "owner"
            | "member-Admin"
            | "admin-of-a-paused-server"
            | "admin-no-licence"
            | "admin-expired-licence"
            | "admin-level-360"
            | "admin-licence-not-the-owners"
            | "admin-licence-unknown" => Some(Allowed),
            "member-Manager" | "member-Viewer" | "outsider" => Some(Refused(403)),
            "admin-server-unknown" => Some(Refused(404)),
            _ => None,
        },
        // the server is in CLUSTER, the path names FOREIGN: an unknown server for every caller
        Gate::ServerAdminForeignPath => Some(Refused(404)),
    }
}

fn is_transient(name: &str) -> bool {
    matches!(
        name,
        "Unavailable" | "Overloaded" | "LockNotAvailable" | "Retryable" | "ConnectionLost"
    )
}

/// The metamorphic property of every gate that reads the new facts. A violation is RECORDED and the matrix goes on (so that a plant or a
/// bug is named by its gate, its class and its kind, and never shadowed by another one that fails first); the test fails at the end with
/// the distinct (gate, class, kind) triples and one example each.
#[tokio::test]
async fn qa_every_new_read_fails_closed_for_every_gate_scenario_and_class() {
    let port = Port::new();
    let state = state_over(port.clone()).await;
    let scenarios = scenarios();

    let mut cases = 0usize;
    let mut reached_cases = 0usize;
    // (gate, selector, class) -> the distinct failures over the scenarios that reach the read
    let mut identity: BTreeMap<(String, Selector, &'static str), BTreeSet<String>> =
        BTreeMap::new();
    // which (gate, read) pairs were ever reached, to print the matrix
    let mut reads_of_gate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // (gate, class, kind) -> (how many, the first example)
    let mut violations: BTreeMap<(String, String, &'static str), (usize, String)> = BTreeMap::new();
    let mut violate = |gate: Gate, class: &str, kind: &'static str, example: String| {
        let entry = violations
            .entry((format!("{gate:?}"), class.to_string(), kind))
            .or_insert((0, example));
        entry.0 += 1;
    };

    for &gate in GATES {
        for scenario in &scenarios {
            let (healthy, reached) = answer(&port, &state, gate, scenario, None).await;
            if reached || matches!(healthy, Out::Panicked | Out::NoDecision) {
                violate(
                    gate,
                    "none",
                    "the healthy answer is not an answer",
                    format!("{}: {healthy:?}", scenario.name),
                );
            }
            // the decision table of the healthy answers (what every gate has always decided), so that a gate that decides wrongly when
            // NOTHING fails is red here too, and not only a gate that fails open
            match (expected(gate, scenario.name), &healthy) {
                (None, _) => {}
                (Some(Expect::Allowed), Out::Allowed(_)) => {}
                (Some(Expect::Refused(want)), Out::Refused { status, .. }) if *status == want => {}
                (Some(want), got) => violate(
                    gate,
                    "none",
                    "a healthy decision is not the table's",
                    format!("{}: wanted {want:?}, got {got:?}", scenario.name),
                ),
            }
            for &method in METHODS {
                for occurrence in 1..=3 {
                    let selector = Selector { method, occurrence };
                    for (class, fault) in classes() {
                        cases += 1;
                        let (out, reached) = answer(
                            &port,
                            &state,
                            gate,
                            scenario,
                            Some((selector.clone(), fault.clone())),
                        )
                        .await;
                        let label = format!("{} / {method}#{occurrence}: {out:?}", scenario.name);
                        if !reached {
                            if out != healthy {
                                violate(
                                    gate,
                                    class,
                                    "a read nobody asked changed the answer",
                                    label,
                                );
                            }
                            continue;
                        }
                        reached_cases += 1;
                        reads_of_gate
                            .entry(format!("{gate:?}"))
                            .or_default()
                            .insert(format!("{method}#{occurrence}"));
                        match (&fault, &out) {
                            (Fault::Panics, Out::Panicked) => {}
                            (Fault::Hangs, Out::NoDecision) => {}
                            (
                                Fault::Fails(_),
                                Out::Failed {
                                    text,
                                    status,
                                    retry_after,
                                    ..
                                },
                            ) => {
                                for secret in [
                                    "secret_column",
                                    "secret_constraint",
                                    "secret_operation",
                                    "42703",
                                    "pool full",
                                ] {
                                    if text.contains(secret) {
                                        violate(
                                            gate,
                                            class,
                                            "the text of the failed read reaches the answer",
                                            label.clone(),
                                        );
                                    }
                                }
                                if is_transient(class) {
                                    if *status != 503 {
                                        violate(
                                            gate,
                                            class,
                                            "a transient class is not a 503",
                                            label.clone(),
                                        );
                                    }
                                    // the gates of a fixed text answer `Retry-After` through their 503 as well
                                    if !retry_after.is_some_and(|s| s >= 1) {
                                        violate(
                                            gate,
                                            class,
                                            "a transient failure does not say when to come back",
                                            label.clone(),
                                        );
                                    }
                                } else if !fixed_text_gate(gate) && *status != 500 {
                                    violate(
                                        gate,
                                        class,
                                        "any other failure of a read is not the fixed 500",
                                        label.clone(),
                                    );
                                }
                                identity
                                    .entry((format!("{gate:?}"), selector.clone(), class))
                                    .or_default()
                                    .insert(format!("{out:?}"));
                            }
                            (_, Out::Allowed(_)) => {
                                violate(gate, class, "ALLOWED on a failed read", label);
                            }
                            (_, Out::Refused { .. }) => {
                                violate(
                                    gate,
                                    class,
                                    "REFUSED (a decision about the caller) on a failed read",
                                    label,
                                );
                            }
                            _ => violate(gate, class, "an unexpected outcome", label),
                        }
                    }
                }
            }
        }
    }

    // the failure of a read is the same for every caller that reaches it
    for ((gate, selector, class), outs) in &identity {
        if outs.len() != 1 {
            let gate_of = GATES
                .iter()
                .copied()
                .find(|g| format!("{g:?}") == *gate)
                .expect("a gate");
            violate(
                gate_of,
                class,
                "the failure differs between callers",
                format!("{selector:?}: {outs:?}"),
            );
        }
    }
    // every gate asks at least one read of the new facts or of the old ones (a matrix that reached nothing proves nothing)
    for &gate in GATES {
        let reads = reads_of_gate.get(&format!("{gate:?}"));
        if !reads.is_some_and(|r| !r.is_empty()) {
            violate(
                gate,
                "none",
                "no read of this gate was ever reached",
                String::new(),
            );
        }
    }
    println!("QA-PG2C2 cases {cases}, reached {reached_cases}");
    for (gate, reads) in &reads_of_gate {
        println!("QA-PG2C2 {gate}: {reads:?}");
    }
    let report: Vec<String> = violations
        .iter()
        .map(|((gate, class, kind), (n, example))| {
            format!("{gate} | {class} | {kind} x {n}: {example}")
        })
        .collect();
    assert!(
        report.is_empty(),
        "{} distinct violations:\n{}",
        report.len(),
        report.join("\n")
    );
}

/// The limiter of the warning of a lock, a retry and a cut connection (F-5) is a `static` whose interval is ZERO in this crate's tests
/// and ten seconds otherwise: `cfg!(test)` cannot be observed from a test, so the construction itself is pinned by its source text (the
/// seam test of the author proves the limit with a gate of its own, and a build that inverted the condition, or dropped it, would pass
/// every test: plant g23).
#[test]
fn qa_the_busy_log_gate_is_limited_outside_the_tests_and_unlimited_inside() {
    let source = include_str!("http/support.rs");
    let flat: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        flat.contains("IntervalGate::new(ifcfg!(test){StdDuration::ZERO}else{BUSY_LOG_INTERVAL})"),
        "BUSY_LOG_GATE must be IntervalGate::new(if cfg!(test) {{ ZERO }} else {{ BUSY_LOG_INTERVAL }})"
    );
    assert!(
        flat.contains("BUSY_LOG_INTERVAL:StdDuration=StdDuration::from_secs(10);"),
        "the interval of the warning is ten seconds"
    );
}

/// The new reads that the gates ask must be the ones the table of the TESTING record names: the gate that reads `server_paused` is
/// the tunnel gate only; `server_licences` the three licence gates; `licence_of_server_owner` the ownership gate only (a platform admin
/// is exempt: nothing is read); `directory.server_owner` the customer read only. A gate that asks a read it should not is a gate whose
/// failure surface is not the documented one.
#[tokio::test]
async fn qa_which_gate_asks_which_new_read() {
    let port = Port::new();
    let state = state_over(port.clone()).await;
    let mut reached_by: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for &gate in GATES {
        for scenario in scenarios() {
            for &method in METHODS {
                let (_, reached) = answer(
                    &port,
                    &state,
                    gate,
                    &scenario,
                    Some((
                        Selector {
                            method,
                            occurrence: 1,
                        },
                        Fault::Fails(RepoError::Internal("x".into())),
                    )),
                )
                .await;
                if reached {
                    reached_by
                        .entry(method)
                        .or_default()
                        .insert(format!("{gate:?}"));
                }
            }
        }
    }
    let of = |m: &str| -> Vec<String> {
        reached_by
            .get(m)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    };
    assert_eq!(of("server_paused"), vec!["RemoteSession".to_string()]);
    assert_eq!(
        of("server_licences"),
        vec![
            "IntegrityAdminExempt".to_string(),
            "IntegrityNonAdmin".to_string(),
            "RemoteSession".to_string(),
            "Total".to_string()
        ]
    );
    assert_eq!(
        of("licence_of_server_owner"),
        vec!["LicenceOwnership".to_string()]
    );
    assert_eq!(
        of("directory.server_owner"),
        vec!["CustomerOfServer".to_string()]
    );
    // the platform admin's exemption: the integrity gate asked of an administrator reads no licence at all
    let mut admin_reads = BTreeSet::new();
    for scenario in scenarios()
        .into_iter()
        .filter(|s| s.name == "platform-admin")
    {
        let (_, reached) = answer(
            &port,
            &state,
            Gate::IntegrityAdminExempt,
            &scenario,
            Some((
                Selector {
                    method: "server_licences",
                    occurrence: 1,
                },
                Fault::Fails(RepoError::Internal("x".into())),
            )),
        )
        .await;
        admin_reads.insert(reached);
    }
    assert_eq!(
        admin_reads,
        BTreeSet::from([false]),
        "the integrity gate reads nothing for a platform admin"
    );
}
