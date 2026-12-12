//! VEZHA-35 PG2c-2: the licence gates and the server-owner read over a SCRIPTED access port (plain tier: no database), and what a
//! failed read of a gate is (PG2c-1b QA F-2 and F-5).
//!
//! The gates this slice moves behind the port, each read through ONE port method on the directory pool:
//!
//! | gate | reads | decides |
//! |---|---|---|
//! | `require_remote_session_allowed` (the three tunnels' upgrade and the watchdog's tick of their sessions) | `server_paused`, then `server_licences` | 404 unknown server, 403 paused, 403 no licence |
//! | `require_total_license`, `require_integrity_license` (the forensic and integrity routes) | `server_licences` | 403 below Total; the integrity gate reads nothing for a platform admin |
//! | `require_license_of_cluster_owner_db` (the attach of a licence) | `licence_of_server_owner` | 404 for a licence that is not the cluster owner's or not there; nothing read for a platform admin |
//! | `customer_of_server` (the issue of a licence to a server) | `ClusterDirectory::server_owner` | the customer, or 404 for an unknown server |
//!
//! What the tests pin, per gate (the three plain tests PG2c-1b asked for each new gate, copied from `pg2b_access_port_tests`): a read
//! that FAILS, of every class, is the failure of the request and never a decision (not "not paused", not "Free", not "licensed", not
//! "not the owner's", not "no such server"); it is also the failure of the request when it fails LATE (the first read answered and the
//! second fails: the hole plant a12 of PG2c-1b showed, here the licence read after the pause read); the healthy answers are the ones the
//! routes always gave. And the two status mappings of this slice: a connection cut under a gate READ is the retryable 503 with
//! `Retry-After: 1` (F-2), and the warning of a lock, a unit to run again or a cut connection is one line per window with the count
//! held back (F-5).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{
    ClusterAccess, ClusterDirectory, ClusterOwner, Ports, RepoError, ServerOwner,
};
use vezha_domain::datetime;
use vezha_domain::licence_resolver::Assignment;
use vezha_domain::policy::LicenceFacts;

use crate::AppState;
use crate::auth_db_outage_tests::LogBuffer;
use crate::codes;
use crate::http::access::{get_caller_cluster_role_db, require_license_of_cluster_owner_db};
use crate::http::api_error::ApiError;
use crate::http::auth_support::AuthContext;
use crate::http::licences::customer_of_server;
use crate::http::server_ops::{
    ERR_LICENSE_LEVEL_UNAVAILABLE, require_integrity_license, require_total_license,
};
use crate::http::support::{
    BUSY_LOG_INTERVAL, repo_api_error, repo_api_error_gated_with, repo_read_api_error,
    repo_read_api_error_gated,
};
use crate::http::ws::require_remote_session_allowed;
use crate::log_gate::IntervalGate;

const SERVER: Uuid = Uuid::from_u128(0x5E);
const LICENCE: Uuid = Uuid::from_u128(0x11);
const CUSTOMER: Uuid = Uuid::from_u128(0xC1);
const CLUSTER: Uuid = Uuid::from_u128(0xCC);

/// The ten classes of a failed read (the matrix of the PG2c-1b QA).
fn classes() -> Vec<RepoError> {
    vec![
        RepoError::Unavailable("pool full".into()),
        RepoError::Overloaded,
        RepoError::LockNotAvailable,
        RepoError::Retryable,
        RepoError::Timeout,
        RepoError::ConnectionLost,
        RepoError::Internal("sqlstate 42703: column \"secret_column\" does not exist".into()),
        RepoError::NotNull {
            column: Some("secret_column".into()),
        },
        RepoError::Reference {
            constraint: Some("secret_constraint".into()),
        },
        RepoError::Conflict {
            constraint: Some("secret_constraint".into()),
        },
    ]
}

/// What the scripted port answers, per read; every read is recorded, and the reads of the OTHER facts are failures (a gate that reads
/// what it should not is red).
struct Script {
    paused: Mutex<Result<Option<bool>, RepoError>>,
    licences: Mutex<Result<Option<LicenceFacts>, RepoError>>,
    owned: Mutex<Result<Option<bool>, RepoError>>,
    cluster_owner: Mutex<Result<Option<Uuid>, RepoError>>,
    server_owner: Mutex<Result<Option<ServerOwner>, RepoError>>,
    calls: Mutex<Vec<&'static str>>,
}

impl Script {
    fn new() -> Arc<Script> {
        Arc::new(Script {
            paused: Mutex::new(Ok(Some(false))),
            licences: Mutex::new(Ok(Some(total()))),
            owned: Mutex::new(Ok(Some(true))),
            cluster_owner: Mutex::new(Ok(Some(CUSTOMER))),
            server_owner: Mutex::new(Ok(Some(ServerOwner {
                cluster: CLUSTER,
                owner: CUSTOMER,
            }))),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }
}

fn unexpected(call: &'static str) -> RepoError {
    RepoError::Internal(format!("{call}: this gate must not read this fact"))
}

#[tonic::async_trait]
impl ClusterAccess for Script {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        self.record("owner");
        Err(unexpected("owner"))
    }

    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        self.record("member_role");
        Err(unexpected("member_role"))
    }

    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        self.record("holds_grant");
        Err(unexpected("holds_grant"))
    }

    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.record("server_cluster");
        Err(unexpected("server_cluster"))
    }

    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        self.record("server_paused");
        self.paused.lock().unwrap().clone()
    }

    async fn server_licences(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        self.record("server_licences");
        self.licences.lock().unwrap().clone()
    }

    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        self.record("licence_of_server_owner");
        self.owned.lock().unwrap().clone()
    }

    async fn account_standing(
        &self,
        _user: Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
        self.record("account_standing");
        Ok(None)
    }
}

#[tonic::async_trait]
impl ClusterDirectory for Script {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.record("directory.owner");
        self.cluster_owner.lock().unwrap().clone()
    }

    async fn server_owner(&self, _server: Uuid) -> Result<Option<ServerOwner>, RepoError> {
        self.record("directory.server_owner");
        self.server_owner.lock().unwrap().clone()
    }
}

fn day(text: &str) -> datetime::Day {
    datetime::parse_day(text).expect("a day")
}

/// The facts of one assignment of `level`, valid from 2020-01-01 to `end`, judged on 2026-12-01.
fn assignment(level: &str, end: &str) -> Assignment {
    Assignment {
        level: level.to_string(),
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
        judged_on: day("2026-12-01"),
        assignments,
    }
}

fn total() -> LicenceFacts {
    facts_of(vec![assignment("Total", "2099-12-31")])
}

fn caller(is_admin: bool) -> AuthContext {
    AuthContext {
        user_id: Uuid::from_u128(0xCA),
        is_admin,
    }
}

/// A real state over a pool with no database behind it, whose access and directory ports are `script`.
async fn state_over(script: Arc<Script>) -> Arc<AppState> {
    let app = crate::http_harness::TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.ports = Arc::new(Ports {
        cluster_access: script.clone(),
        clusters: script,
        ..(*state.ports).clone()
    });
    Arc::new(state)
}

/// The status the class of a failed read gives a gate that answers the pool's 503 for the pool's classes and the 500 `0x00FF0002` for the
/// others (the helpers of `http/access.rs`), with F-2: a connection cut under a read is a retryable 503.
fn read_status(error: &RepoError) -> StatusCode {
    match error {
        RepoError::Unavailable(_)
        | RepoError::Overloaded
        | RepoError::LockNotAvailable
        | RepoError::Retryable
        | RepoError::ConnectionLost => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn no_leak(refusal: &ApiError) {
    let text = format!("{refusal:?}");
    for secret in ["secret_column", "secret_constraint", "42703", "pool full"] {
        assert!(
            !text.contains(secret),
            "the failure's text never reaches the answer: {text}"
        );
    }
}

// -- the paused / licence gate of the tunnels and of the watchdog's tick ----------------------------------------------------------

/// A read of the gate that FAILS is the failure of the request: for EVERY class, the first read (the pause) and the second (the licence,
/// asked only when the pause read answered "not paused": the LATE read, plant a12 of PG2c-1b). The pool's own refusal is the pool's 503
/// `0x00090001` (it was the in-tree pool's), every other class the gate's own 503 `ERR_REMOTE_SESSION_GATE_UNAVAILABLE`; none is a 403
/// (a decision about the server), none a 404, none an `Ok` (a session on a paused or an unlicensed server).
#[tokio::test]
async fn a_failed_read_of_the_remote_session_gate_is_the_failure_of_the_request_never_a_decision() {
    for failing in ["server_paused", "server_licences"] {
        for error in classes() {
            let script = Script::new();
            match failing {
                "server_paused" => *script.paused.lock().unwrap() = Err(error.clone()),
                _ => *script.licences.lock().unwrap() = Err(error.clone()),
            }
            let state = state_over(script.clone()).await;
            let refusal = require_remote_session_allowed(&state, SERVER)
                .await
                .expect_err(&format!(
                    "{failing} fails with {error:?}: the failure of the request, never an open session"
                ));
            assert_eq!(
                refusal.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{failing} {error:?}"
            );
            let expected_code = if matches!(error, RepoError::Unavailable(_)) {
                0x0009_0001
            } else {
                codes::ERR_REMOTE_SESSION_GATE_UNAVAILABLE
            };
            assert_eq!(refusal.code, expected_code, "{failing} {error:?}");
            no_leak(&refusal);
            // the reads stop at the failure: a failed pause read never asks the licence
            let expected_calls: Vec<&str> = if failing == "server_paused" {
                vec!["server_paused"]
            } else {
                vec!["server_paused", "server_licences"]
            };
            assert_eq!(script.calls(), expected_calls, "{failing} {error:?}");
        }
    }
}

/// The healthy decisions the gate has always made, from the facts it is given: an unknown server is the 404, a paused server the 403
/// (before the licence is read), no licence (no assignment, a paused, a deleted, a cancelled, an expired, a deactivated licence or one of
/// an unknown level) the 403, and any licence in force opens the session, whatever its level.
#[tokio::test]
async fn the_remote_session_gate_decides_from_the_facts_it_is_given() {
    let ask = |paused: Result<Option<bool>, RepoError>,
               licences: Result<Option<LicenceFacts>, RepoError>| async move {
        let script = Script::new();
        *script.paused.lock().unwrap() = paused;
        *script.licences.lock().unwrap() = licences;
        let state = state_over(script.clone()).await;
        let answer = require_remote_session_allowed(&state, SERVER).await;
        (answer, script.calls())
    };
    // an unknown server
    let (answer, calls) = ask(Ok(None), Ok(Some(total()))).await;
    let refusal = answer.expect_err("an unknown server");
    assert_eq!(
        (refusal.status, refusal.code),
        (StatusCode::NOT_FOUND, codes::ERR_SERVER_NOT_FOUND)
    );
    assert_eq!(calls, vec!["server_paused"]);
    // paused: refused before the licence is read
    let (answer, calls) = ask(Ok(Some(true)), Ok(Some(total()))).await;
    let refusal = answer.expect_err("a paused server");
    assert_eq!(
        (refusal.status, refusal.code),
        (
            StatusCode::FORBIDDEN,
            codes::ERR_REMOTE_SESSION_SERVER_PAUSED
        )
    );
    assert_eq!(calls, vec!["server_paused"]);
    // a licence in force opens the session, whatever its level
    for level in ["Total", "Level720", "Level360", "720"] {
        let facts = facts_of(vec![assignment(level, "2099-12-31")]);
        let (answer, calls) = ask(Ok(Some(false)), Ok(Some(facts))).await;
        answer.unwrap_or_else(|e| panic!("{level}: {e:?}"));
        assert_eq!(calls, vec!["server_paused", "server_licences"]);
    }
    // every way a licence does not count
    let marks: Vec<(&str, LicenceFacts)> = vec![
        ("no assignment", facts_of(Vec::new())),
        (
            "paused",
            facts_of(vec![Assignment {
                paused: true,
                ..assignment("Total", "2099-12-31")
            }]),
        ),
        (
            "deleted",
            facts_of(vec![Assignment {
                deleted: true,
                ..assignment("Total", "2099-12-31")
            }]),
        ),
        (
            "cancelled",
            facts_of(vec![Assignment {
                is_active: false,
                ..assignment("Total", "2099-12-31")
            }]),
        ),
        ("expired", facts_of(vec![assignment("Total", "2025-12-31")])),
        (
            "deactivated",
            facts_of(vec![Assignment {
                deactivated: true,
                ..assignment("Total", "2099-12-31")
            }]),
        ),
        (
            "not yet active",
            facts_of(vec![Assignment {
                activates_at: day("2098-01-01"),
                ..assignment("Total", "2099-12-31")
            }]),
        ),
        (
            "an unknown level",
            facts_of(vec![assignment("Level9999", "2099-12-31")]),
        ),
    ];
    for (what, facts) in marks {
        let (answer, _) = ask(Ok(Some(false)), Ok(Some(facts))).await;
        let refusal = answer.expect_err(what);
        assert_eq!(
            (refusal.status, refusal.code),
            (StatusCode::FORBIDDEN, codes::ERR_REMOTE_SESSION_NO_LICENCE),
            "{what}"
        );
    }
    // and no assignment at all: the same 403, not a failure
    let (answer, _) = ask(Ok(Some(false)), Ok(None)).await;
    assert_eq!(
        answer.expect_err("Free").code,
        codes::ERR_REMOTE_SESSION_NO_LICENCE
    );
}

// -- the Total gate of the forensic and integrity routes -------------------------------------------------------------------------

/// A licence read that FAILS is the failure of the request for the forensic gate and for the integrity gate (a platform admin is exempt
/// from the second, and from its read, only): the pool's 503 for a refused checkout, the gate's own 503 `ERR_LICENSE_LEVEL_UNAVAILABLE`
/// for every other class (VEZHA-214: a failed lookup is not Free), never the 403 that tells a licensed user the licence is missing
/// and never `Ok`.
#[tokio::test]
async fn a_failed_read_of_the_total_gate_is_the_failure_of_the_request_never_free_and_never_total()
{
    for error in classes() {
        for gate in ["forensics", "integrity"] {
            let script = Script::new();
            *script.licences.lock().unwrap() = Err(error.clone());
            let state = state_over(script.clone()).await;
            let answer = match gate {
                "forensics" => require_total_license(&state, SERVER).await,
                _ => require_integrity_license(&state, SERVER, &caller(false)).await,
            };
            let refusal =
                answer.expect_err(&format!("{gate}: {error:?} is the failure of the request"));
            assert_eq!(
                refusal.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{gate} {error:?}"
            );
            let expected_code = if matches!(error, RepoError::Unavailable(_)) {
                0x0009_0001
            } else {
                ERR_LICENSE_LEVEL_UNAVAILABLE
            };
            assert_eq!(refusal.code, expected_code, "{gate} {error:?}");
            no_leak(&refusal);
            assert_eq!(script.calls(), vec!["server_licences"], "{gate}");
        }
        // the integrity gate of a platform admin reads nothing, so a failing licence read cannot touch it
        let script = Script::new();
        *script.licences.lock().unwrap() = Err(error.clone());
        let state = state_over(script.clone()).await;
        require_integrity_license(&state, SERVER, &caller(true))
            .await
            .expect("a platform admin is exempt from the integrity gate");
        assert!(script.calls().is_empty(), "{error:?}");
        // the forensic gate has no exemption: a platform admin is asked too (and the failure is the failure)
        let script = Script::new();
        *script.licences.lock().unwrap() = Err(error.clone());
        let state = state_over(script.clone()).await;
        assert!(require_total_license(&state, SERVER).await.is_err());
    }
}

/// The decisions from the facts: Total passes, every lower level or no licence at all is the 403 `0x000D0032` with the route's text.
#[tokio::test]
async fn the_total_gate_decides_from_the_facts_it_is_given() {
    for (what, facts, passes) in [
        ("Total", Some(total()), true),
        (
            "Level720",
            Some(facts_of(vec![assignment("Level720", "2099-12-31")])),
            false,
        ),
        (
            "Level360",
            Some(facts_of(vec![assignment("Level360", "2099-12-31")])),
            false,
        ),
        (
            "expired Total",
            Some(facts_of(vec![assignment("Total", "2025-12-31")])),
            false,
        ),
        ("no assignment", None, false),
        // the highest level that counts wins: a Total next to a 360 passes
        (
            "Total and 360",
            Some(facts_of(vec![
                assignment("Level360", "2099-12-31"),
                assignment("Total", "2099-12-31"),
            ])),
            true,
        ),
    ] {
        let script = Script::new();
        *script.licences.lock().unwrap() = Ok(facts);
        let state = state_over(script.clone()).await;
        let answer = require_total_license(&state, SERVER).await;
        if passes {
            answer.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        } else {
            let refusal = answer.expect_err(what);
            assert_eq!(
                (refusal.status, refusal.code),
                (StatusCode::FORBIDDEN, 0x000D0032),
                "{what}"
            );
        }
    }
}

// -- the licence ownership gate of the attach -------------------------------------------------------------------------------------

/// A read that FAILS is the failure of the request: the pool's 503 for its classes (a connection cut under the read included, F-2), the
/// fixed 500 `0x00FF0002` "failed to check license ownership" for the others. Never the 404 `0x00080039` (the answer "that licence is
/// not yours or not there": a transient failure would tell the owner of a licence that it does not exist) and never `Ok` (an attach of
/// someone else's licence).
#[tokio::test]
async fn a_failed_read_of_the_licence_ownership_gate_is_the_failure_of_the_request_never_not_found_and_never_owned()
 {
    for error in classes() {
        let script = Script::new();
        *script.owned.lock().unwrap() = Err(error.clone());
        let state = state_over(script.clone()).await;
        let refusal = require_license_of_cluster_owner_db(&state, SERVER, LICENCE, &caller(false))
            .await
            .expect_err(&format!("{error:?} is the failure of the request"));
        assert_eq!(refusal.status, read_status(&error), "{error:?}");
        assert_ne!(
            refusal.code, 0x00080039,
            "{error:?} is no verdict on the licence"
        );
        if refusal.status == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(refusal.code, 0x00FF0002, "{error:?}");
            assert_eq!(refusal.message, "failed to check license ownership");
        } else {
            assert_eq!(refusal.code, 0x0009_0001, "{error:?}");
        }
        no_leak(&refusal);
        assert_eq!(script.calls(), vec!["licence_of_server_owner"]);
    }
}

/// The healthy decisions: the owner's licence passes, someone else's and one that is not there are the same 404, and a platform admin is
/// exempt and the licence is not even read.
#[tokio::test]
async fn the_licence_ownership_gate_decides_from_the_fact_it_is_given() {
    for (what, owned, passes) in [
        ("the owner's", Ok(Some(true)), true),
        ("someone else's", Ok(Some(false)), false),
        ("not there", Ok(None), false),
    ] {
        let script = Script::new();
        *script.owned.lock().unwrap() = owned;
        let state = state_over(script.clone()).await;
        let answer =
            require_license_of_cluster_owner_db(&state, SERVER, LICENCE, &caller(false)).await;
        if passes {
            answer.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        } else {
            let refusal = answer.expect_err(what);
            assert_eq!(
                (refusal.status, refusal.code, refusal.message.as_str()),
                (StatusCode::NOT_FOUND, 0x00080039, "license not found"),
                "{what}: one answer for both, so the answer says nothing about the licence"
            );
        }
        assert_eq!(script.calls(), vec!["licence_of_server_owner"], "{what}");
    }
    let script = Script::new();
    *script.owned.lock().unwrap() = Err(RepoError::Internal("must not be read".into()));
    let state = state_over(script.clone()).await;
    require_license_of_cluster_owner_db(&state, SERVER, LICENCE, &caller(true))
        .await
        .expect("a platform admin is exempt");
    assert!(script.calls().is_empty());
}

// -- the customer of a licence issued to a server ---------------------------------------------------------------------------------

/// The directory's `server_owner`: the maker of the server's cluster is the customer; an unknown server is the 404 `0x00080034`; a read
/// that FAILS is the failure of the request (the pool's 503 for its classes, the 500 `0x00FF0002` "failed to load server" for the others)
/// and never "no such server" (a transient failure must not tell the platform admin that the server is gone) and never a customer.
#[tokio::test]
async fn the_customer_of_a_licence_is_the_maker_of_the_servers_cluster_and_a_failed_read_is_never_a_customer()
 {
    let script = Script::new();
    let state = state_over(script.clone()).await;
    assert_eq!(customer_of_server(&state, SERVER).await.unwrap(), CUSTOMER);
    *script.server_owner.lock().unwrap() = Ok(None);
    let refusal = customer_of_server(&state, SERVER).await.unwrap_err();
    assert_eq!(
        (refusal.status, refusal.code),
        (StatusCode::NOT_FOUND, 0x00080034)
    );
    for error in classes() {
        *script.server_owner.lock().unwrap() = Err(error.clone());
        let refusal = customer_of_server(&state, SERVER)
            .await
            .expect_err(&format!("{error:?} is the failure of the request"));
        assert_eq!(refusal.status, read_status(&error), "{error:?}");
        assert_ne!(
            refusal.code, 0x00080034,
            "{error:?} says nothing about the server"
        );
        no_leak(&refusal);
    }
}

// -- the cluster every cluster route loads before its access check ---------------------------------------------------------------

/// The maker of the cluster a route loads before its access check (`cluster_owner_for_route`, the 14 reads that were `SELECT .. FROM
/// clusters WHERE id = $1` on the handler's own connection): the maker, `None` for a cluster that is not there (the route's own 404, which
/// the CALLER maps), and for a read that FAILS the failure of the request with the ROUTE's own text (the pool's 503 for its classes, the
/// fixed 500 for the others), never `None` (a 404 "cluster not found" for a cluster that is there, told to its member) and never a maker.
#[tokio::test]
async fn a_failed_cluster_read_of_a_route_is_the_failure_of_the_request_never_not_found() {
    use crate::http::access::cluster_owner_for_route;
    let script = Script::new();
    let state = state_over(script.clone()).await;
    assert_eq!(
        cluster_owner_for_route(&state, CLUSTER, "failed to load cluster for audit")
            .await
            .unwrap(),
        Some(CUSTOMER)
    );
    *script.cluster_owner.lock().unwrap() = Ok(None);
    assert_eq!(
        cluster_owner_for_route(&state, CLUSTER, "failed to load cluster for audit")
            .await
            .unwrap(),
        None
    );
    for error in classes() {
        *script.cluster_owner.lock().unwrap() = Err(error.clone());
        let refusal = cluster_owner_for_route(&state, CLUSTER, "failed to load cluster for audit")
            .await
            .expect_err(&format!("{error:?} is the failure of the request"));
        assert_eq!(refusal.status, read_status(&error), "{error:?}");
        if refusal.status == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(refusal.code, 0x00FF0002, "{error:?}");
            assert_eq!(refusal.message, "failed to load cluster for audit");
        } else {
            assert_eq!(refusal.code, 0x0009_0001, "{error:?}");
        }
        no_leak(&refusal);
    }
}

// -- F-2: a connection cut under a gate READ is a retryable 503 -------------------------------------------------------------------

/// PG2c-1b QA F-2: a connection that is cut in the middle of a gate read (a failover, a restart, a killed backend) is the 503 to retry
/// with `Retry-After: 1`, not the fixed 500: the read changed nothing and nothing before it did, so the same request is safe to repeat.
/// It is the class of a gate read ONLY: the same cut under a WRITE (`repo_api_error`) stays the fixed 500, because its outcome is
/// unknown; and a statement that ended by the bound (`Timeout`) stays a 500 for both (the same read would wait the same bound again).
#[tokio::test]
async fn a_connection_cut_under_a_gate_read_is_a_retryable_503_and_under_a_write_still_the_fixed_500()
 {
    // the read mapping itself
    let cut = repo_read_api_error("failed to read", RepoError::ConnectionLost);
    assert_eq!(cut.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cut.code, 0x0009_0001);
    assert_eq!(cut.retry_after_secs(), Some(1));
    let timeout = repo_read_api_error("failed to read", RepoError::Timeout);
    assert_eq!(timeout.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(timeout.code, 0x00FF0002);
    // a write keeps the outcome-unknown 500
    let write = repo_api_error("failed to write", RepoError::ConnectionLost);
    assert_eq!(write.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(write.code, 0x00FF0002);
    // the other classes of the read are the table of PG2a
    let lock = repo_read_api_error("failed to read", RepoError::LockNotAvailable);
    assert_eq!(
        (lock.status, lock.retry_after_secs()),
        (StatusCode::SERVICE_UNAVAILABLE, Some(5))
    );
    let retry = repo_read_api_error("failed to read", RepoError::Retryable);
    assert_eq!(
        (retry.status, retry.retry_after_secs()),
        (StatusCode::SERVICE_UNAVAILABLE, Some(1))
    );
    // and through the gates that read: the licence ownership read and the customer read
    let script = Script::new();
    let state = state_over(script.clone()).await;
    *script.owned.lock().unwrap() = Err(RepoError::ConnectionLost);
    *script.server_owner.lock().unwrap() = Err(RepoError::ConnectionLost);
    let refusals = [
        (
            "ownership",
            require_license_of_cluster_owner_db(&state, SERVER, LICENCE, &caller(false))
                .await
                .unwrap_err(),
        ),
        (
            "customer",
            customer_of_server(&state, SERVER).await.unwrap_err(),
        ),
    ];
    for (gate, refusal) in refusals {
        assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE, "{gate}");
        assert_eq!(refusal.retry_after_secs(), Some(1), "{gate}");
    }
    // the role ladder's own reads (the owner, the member row, the grant) map their failures the same way
    struct Cut;
    #[tonic::async_trait]
    impl ClusterAccess for Cut {
        async fn owner(&self, _c: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn member_role(&self, _c: Uuid, _u: Uuid) -> Result<Option<String>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn holds_grant(&self, _c: Uuid, _u: Uuid) -> Result<bool, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn server_cluster(&self, _s: Uuid) -> Result<Option<Uuid>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn server_paused(&self, _s: Uuid) -> Result<Option<bool>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn server_licences(&self, _s: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn licence_of_server_owner(
            &self,
            _s: Uuid,
            _l: Uuid,
        ) -> Result<Option<bool>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
        async fn account_standing(
            &self,
            _u: Uuid,
        ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
            Err(RepoError::ConnectionLost)
        }
    }
    let app = crate::http_harness::TestApp::unconnected().await;
    let mut cut_state = (*app.state).clone();
    cut_state.ports = Arc::new(Ports {
        cluster_access: Arc::new(Cut),
        ..(*cut_state.ports).clone()
    });
    let refusal = get_caller_cluster_role_db(&cut_state, CLUSTER, &caller(false))
        .await
        .unwrap_err();
    assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal.retry_after_secs(), Some(1));
    let refusal = crate::http::access::verify_server_access(&cut_state, SERVER, &caller(false))
        .await
        .unwrap_err();
    assert_eq!(
        refusal.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the server's cluster read"
    );
    assert_eq!(refusal.retry_after_secs(), Some(1));
    let refusal = crate::http::access::has_cluster_membership(&cut_state, CLUSTER, &caller(false))
        .await
        .unwrap_err();
    assert_eq!(
        refusal.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the membership gate"
    );
    assert_eq!(refusal.retry_after_secs(), Some(1));
}

// -- F-5: the warning of a retryable failure is one line per window ---------------------------------------------------------------

fn capture() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn lines_with(buffer: &LogBuffer, needle: &str) -> Vec<String> {
    buffer
        .text()
        .lines()
        .filter(|line| line.contains(needle))
        .map(str::to_string)
        .collect()
}

/// PG2c-1b QA F-5: a lock held on the member rows for a minute used to write one `warn` per refused request. Now at most one line per
/// window (10 s per process), and the next one says how many it held back; the answers are the 503 every time. The same gate covers the
/// unit to run again and the connection cut under a read; the class-53 warning keeps its own gate (30 s).
#[test]
fn the_warning_of_a_lock_a_retry_or_a_cut_connection_is_one_line_per_window_with_the_count_held_back()
 {
    assert_eq!(BUSY_LOG_INTERVAL, Duration::from_secs(10));
    for (error, needle) in [
        (RepoError::LockNotAvailable, "a lock could not be taken"),
        (RepoError::Retryable, "run again"),
        (RepoError::ConnectionLost, "connection was lost"),
    ] {
        let (buffer, _guard) = capture();
        let overloaded = IntervalGate::new(Duration::from_secs(30));
        let busy = IntervalGate::new(BUSY_LOG_INTERVAL);
        let start = Instant::now();
        for at in [0, 1, 5, 9] {
            let answer = if matches!(error, RepoError::ConnectionLost) {
                repo_read_api_error_gated(
                    "failed to read",
                    error.clone(),
                    &busy,
                    start + Duration::from_secs(at),
                )
            } else {
                repo_api_error_gated_with(
                    "failed to read",
                    error.clone(),
                    &overloaded,
                    &busy,
                    start + Duration::from_secs(at),
                )
            };
            // the answer is the 503 every time: only the line is held back
            assert_eq!(
                answer.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{error:?} at {at} s"
            );
        }
        assert_eq!(
            lines_with(&buffer, needle).len(),
            1,
            "{error:?}: one line for four failures in one window: {}",
            buffer.text()
        );
        let _ = if matches!(error, RepoError::ConnectionLost) {
            repo_read_api_error_gated(
                "failed to read",
                error.clone(),
                &busy,
                start + Duration::from_secs(10),
            )
        } else {
            repo_api_error_gated_with(
                "failed to read",
                error.clone(),
                &overloaded,
                &busy,
                start + Duration::from_secs(10),
            )
        };
        let lines = lines_with(&buffer, needle);
        assert_eq!(lines.len(), 2, "{error:?}: {}", buffer.text());
        assert!(lines[1].contains("held_back=3"), "{error:?}: {}", lines[1]);
        assert!(lines[0].contains("WARN"), "{}", lines[0]);
    }
}
