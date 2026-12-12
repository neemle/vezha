//! VEZHA-35 PG2b: the access helpers of `http/access.rs` over a SCRIPTED access port (plain tier: no database).
//!
//! The helpers (`get_caller_cluster_role_db`, `has_cluster_access_db`, `get_member_role_db`, `cluster_hidden_from_caller_db`,
//! `require_may_modify_cluster_object_db`) kept their names, their ladders and their fixed texts and read their facts through
//! `state.ports.cluster_access`. The golden of `http_characterization_alerts_tests::pg2b_access_golden` pins what the routes answer on a
//! real database; what it cannot pin is how the helpers READ: which facts, in which order, how far down the ladder before they stop (an
//! admin is decided by the owner read alone, an owner by one read, a hidden cluster by one), and what each failing read becomes. The port
//! here is a script: it answers what the test says and records every call.
//!
//! | what | pinned here |
//! |---|---|
//! | the ladder of `get_caller_cluster_role_db` | cluster absent, platform admin, hidden by a deleted owner, owner, member role (every rank, an unknown role), grant holder, nobody: the rank and the calls that were made |
//! | `has_cluster_access_db` | the same ladder as a bool, and no read at all for a platform admin |
//! | `get_member_role_db` | "Admin" for an admin and an owner, the stored role text of a member, `None` for a hidden cluster and a stranger |
//! | `cluster_hidden_from_caller_db` | only a DELETED owner hides a cluster (not a blocked or a paused one), an admin is never refused and reads nothing |
//! | the ownership rule | the caller's rank through the ladder: creator, Admin, Manager, Viewer, a stranger, a platform admin |
//! | the text and the status of a failed read | each of the 9 reads x each class of failure: the helper's own fixed 500, the pool's 503 for the classes of the wire table |
//! | the owner read of a membership change | a cluster deleted between the role check and the owner read is the fixed 500, never a 404 |

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterDirectory, ClusterOwner, Ports, RepoError};
use vezha_domain::access::{OwnerState, cluster_role_rank};

use crate::AppState;
use crate::http::access::{
    caller_may_create_cluster_objects, caller_may_mint_otp, cluster_hidden_from_caller_db,
    get_caller_cluster_role_db, get_member_role_db, has_cluster_access_db, has_cluster_membership,
    lookup_server_cluster, rank_of_a_caller_with_no_role_last,
    require_may_modify_cluster_object_db, server_role_rank, verify_server_access,
};
use crate::http::auth_support::AuthContext;

/// What the script answers.
#[derive(Clone)]
struct Facts {
    owner: Result<Option<ClusterOwner>, RepoError>,
    member: Result<Option<String>, RepoError>,
    grant: Result<bool, RepoError>,
}

struct Script {
    facts: Mutex<Facts>,
    /// The cluster of every server (PG2c-1), `CLUSTER` unless a test says otherwise.
    server: Mutex<Result<Option<Uuid>, RepoError>>,
    /// Answers of `member_role` that come BEFORE `facts.member`, one per call (PG2c-1: a member row that is there at the membership gate
    /// and gone when the role is read: the race of PG2b QA F-2 and F-5).
    member_first: Mutex<std::collections::VecDeque<Result<Option<String>, RepoError>>>,
    /// Answers of `owner` that come BEFORE `facts.owner`, one per call (PG2c-1b: the membership gate reads the owner and the role ladder
    /// reads it again; a read that answers at the gate and FAILS at the ladder).
    owner_first: Mutex<std::collections::VecDeque<Result<Option<ClusterOwner>, RepoError>>>,
    calls: Mutex<Vec<&'static str>>,
}

impl Script {
    fn new(facts: Facts) -> Arc<Script> {
        Arc::new(Script {
            facts: Mutex::new(facts),
            server: Mutex::new(Ok(Some(CLUSTER))),
            member_first: Mutex::default(),
            owner_first: Mutex::default(),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
}

#[tonic::async_trait]
impl ClusterAccess for Script {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        self.record("owner");
        if let Some(first) = self.owner_first.lock().unwrap().pop_front() {
            return first;
        }
        self.facts.lock().unwrap().owner.clone()
    }

    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        self.record("member_role");
        if let Some(first) = self.member_first.lock().unwrap().pop_front() {
            return first;
        }
        self.facts.lock().unwrap().member.clone()
    }

    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        self.record("holds_grant");
        self.facts.lock().unwrap().grant.clone()
    }

    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.record("server_cluster");
        self.server.lock().unwrap().clone()
    }

    // (PG2c-2: the facts of the licence gates are scripted in `pg2c2_read_failure_tests`; the ladders of this file never ask them)
    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        self.record("server_paused");
        Ok(Some(false))
    }

    async fn server_licences(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_domain::policy::LicenceFacts>, RepoError> {
        self.record("server_licences");
        Ok(None)
    }

    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        self.record("licence_of_server_owner");
        Ok(None)
    }

    async fn account_standing(
        &self,
        _user: Uuid,
    ) -> Result<Option<vezha_domain::access::OwnerStanding>, RepoError> {
        self.record("account_standing");
        Ok(None)
    }
}

/// The directory of the same script: the owner's id only (the lookups of the handlers).
#[tonic::async_trait]
impl ClusterDirectory for Script {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.record("directory.owner");
        self.facts
            .lock()
            .unwrap()
            .owner
            .clone()
            .map(|owner| owner.map(|o| o.id))
    }

    async fn server_owner(
        &self,
        _server: Uuid,
    ) -> Result<Option<vezha_application::ServerOwner>, RepoError> {
        self.record("directory.server_owner");
        Ok(None)
    }
}

const OWNER: Uuid = Uuid::from_u128(0xA0);
const CALLER: Uuid = Uuid::from_u128(0xC0);
const CLUSTER: Uuid = Uuid::from_u128(0xCC);

fn owner_with(state: OwnerState) -> Result<Option<ClusterOwner>, RepoError> {
    Ok(Some(ClusterOwner { id: OWNER, state }))
}

fn facts(owner: Result<Option<ClusterOwner>, RepoError>) -> Facts {
    Facts {
        owner,
        member: Ok(None),
        grant: Ok(false),
    }
}

fn member(role: &str) -> Facts {
    Facts {
        member: Ok(Some(role.to_string())),
        ..facts(owner_with(OwnerState::Active))
    }
}

fn caller(is_admin: bool) -> AuthContext {
    AuthContext {
        user_id: CALLER,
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

/// Runs `$body` over a state whose ports are a script of `$facts`; the answer and the calls the script recorded.
macro_rules! over {
    ($facts:expr, |$state:ident| $body:expr) => {{
        let script = Script::new($facts);
        let $state = state_over(script.clone()).await;
        let answer = $body;
        (answer, script.calls())
    }};
}

fn rank(role: &str) -> Option<u8> {
    Some(cluster_role_rank(role))
}

#[tokio::test]
async fn the_role_ladder_reads_its_facts_in_the_old_order_and_stops_where_the_old_statements_stopped()
 {
    let owner_rank = rank("Owner");
    let the_caller_owns = {
        let mut f = facts(owner_with(OwnerState::Active));
        f.owner = Ok(Some(ClusterOwner {
            id: CALLER,
            state: OwnerState::Active,
        }));
        f
    };
    let all = vec!["owner", "member_role", "holds_grant"];
    // (what the facts are, is it a platform admin who asks, the rank, the reads that were made)
    type Case = (&'static str, Facts, bool, Option<u8>, Vec<&'static str>);
    let cases: Vec<Case> = vec![
        (
            "no such cluster",
            facts(Ok(None)),
            false,
            None,
            vec!["owner"],
        ),
        (
            "no such cluster, a platform admin",
            facts(Ok(None)),
            true,
            None,
            vec!["owner"],
        ),
        (
            "a platform admin",
            facts(owner_with(OwnerState::Active)),
            true,
            owner_rank,
            vec!["owner"],
        ),
        (
            "a platform admin, owner deleted",
            facts(owner_with(OwnerState::Deleted)),
            true,
            owner_rank,
            vec!["owner"],
        ),
        (
            "owner deleted",
            facts(owner_with(OwnerState::Deleted)),
            false,
            None,
            vec!["owner"],
        ),
        (
            "owner blocked: the cluster is not hidden",
            facts(owner_with(OwnerState::Blocked)),
            false,
            None,
            all.clone(),
        ),
        (
            "owner paused: the cluster is not hidden",
            facts(owner_with(OwnerState::PlatformPaused)),
            false,
            None,
            all.clone(),
        ),
        (
            "the caller is the owner",
            the_caller_owns,
            false,
            owner_rank,
            vec!["owner"],
        ),
        (
            "a member: Admin",
            member("Admin"),
            false,
            rank("Admin"),
            vec!["owner", "member_role"],
        ),
        (
            "a member: Manager",
            member("Manager"),
            false,
            rank("Manager"),
            vec!["owner", "member_role"],
        ),
        (
            "a member: Viewer",
            member("Viewer"),
            false,
            rank("Viewer"),
            vec!["owner", "member_role"],
        ),
        (
            "a member with a role nobody knows ranks last",
            member("Auditor"),
            false,
            Some(u8::MAX),
            vec!["owner", "member_role"],
        ),
        (
            "a grant holder acts as the owner",
            Facts {
                grant: Ok(true),
                ..facts(owner_with(OwnerState::Active))
            },
            false,
            owner_rank,
            all.clone(),
        ),
        (
            "a member row outranks a grant",
            Facts {
                grant: Ok(true),
                ..member("Viewer")
            },
            false,
            rank("Viewer"),
            vec!["owner", "member_role"],
        ),
        (
            "a stranger",
            facts(owner_with(OwnerState::Active)),
            false,
            None,
            all.clone(),
        ),
    ];
    assert_eq!(
        rank("Auditor"),
        Some(u8::MAX),
        "an unknown role ranks last: the ladder fails closed"
    );
    for (name, facts, is_admin, expected, expected_calls) in cases {
        let (got, calls) = over!(facts, |state| {
            get_caller_cluster_role_db(&state, CLUSTER, &caller(is_admin))
                .await
                .expect(name)
        });
        assert_eq!(got, expected, "{name}: the rank");
        assert_eq!(calls, expected_calls, "{name}: the facts read, in order");
    }
}

#[tokio::test]
async fn the_access_check_is_the_same_ladder_and_reads_nothing_for_a_platform_admin() {
    let grant = Facts {
        grant: Ok(true),
        ..facts(owner_with(OwnerState::Active))
    };
    let all = vec!["owner", "member_role", "holds_grant"];
    // (name, facts, the owner id the caller passes, is_admin, answer, reads)
    type Case = (&'static str, Facts, Uuid, bool, bool, Vec<&'static str>);
    let cases: Vec<Case> = vec![
        (
            "a platform admin: no read at all, a missing cluster included",
            facts(Ok(None)),
            OWNER,
            true,
            true,
            vec![],
        ),
        (
            "a platform admin, owner deleted",
            facts(owner_with(OwnerState::Deleted)),
            OWNER,
            true,
            true,
            vec![],
        ),
        (
            "owner deleted",
            facts(owner_with(OwnerState::Deleted)),
            CALLER,
            false,
            false,
            vec!["owner"],
        ),
        (
            "the owner (the id the caller passes)",
            facts(owner_with(OwnerState::Active)),
            CALLER,
            false,
            true,
            vec!["owner"],
        ),
        (
            "a member",
            member("Viewer"),
            OWNER,
            false,
            true,
            vec!["owner", "member_role"],
        ),
        ("a grant holder", grant, OWNER, false, true, all.clone()),
        (
            "a stranger",
            facts(owner_with(OwnerState::Active)),
            OWNER,
            false,
            false,
            all.clone(),
        ),
        (
            "a cluster that is not there is not hidden: the caller's checks answer",
            facts(Ok(None)),
            OWNER,
            false,
            false,
            all.clone(),
        ),
    ];
    for (name, facts, owner_id, is_admin, expected, expected_calls) in cases {
        let (got, calls) = over!(facts, |state| {
            has_cluster_access_db(&state, CLUSTER, owner_id, &caller(is_admin))
                .await
                .expect(name)
        });
        assert_eq!(got, expected, "{name}");
        assert_eq!(calls, expected_calls, "{name}: the reads");
    }
}

#[tokio::test]
async fn the_member_role_is_admin_for_an_admin_and_the_owner_the_stored_text_for_a_member_and_nothing_for_a_stranger()
 {
    // (name, facts, the owner id passed, is_admin, answer, reads)
    type Case = (
        &'static str,
        Facts,
        Uuid,
        bool,
        Option<&'static str>,
        Vec<&'static str>,
    );
    let cases: Vec<Case> = vec![
        (
            "a platform admin",
            facts(Ok(None)),
            OWNER,
            true,
            Some("Admin"),
            vec![],
        ),
        (
            "owner deleted",
            facts(owner_with(OwnerState::Deleted)),
            CALLER,
            false,
            None,
            vec!["owner"],
        ),
        (
            "the owner",
            facts(owner_with(OwnerState::Active)),
            CALLER,
            false,
            Some("Admin"),
            vec!["owner"],
        ),
        (
            "a Manager",
            member("Manager"),
            OWNER,
            false,
            Some("Manager"),
            vec!["owner", "member_role"],
        ),
        (
            "the role as stored",
            member("admin"),
            OWNER,
            false,
            Some("admin"),
            vec!["owner", "member_role"],
        ),
        (
            "a stranger",
            facts(owner_with(OwnerState::Active)),
            OWNER,
            false,
            None,
            vec!["owner", "member_role"],
        ),
    ];
    for (name, facts, owner_id, is_admin, expected, expected_calls) in cases {
        let (got, calls) = over!(facts, |state| {
            get_member_role_db(&state, CLUSTER, owner_id, &caller(is_admin))
                .await
                .expect(name)
        });
        assert_eq!(got.as_deref(), expected, "{name}");
        assert_eq!(calls, expected_calls, "{name}: the reads");
    }
}

#[tokio::test]
async fn only_a_deleted_owner_hides_a_cluster_and_an_admin_is_never_refused_without_a_read() {
    for (name, owner, is_admin, hidden, reads) in [
        (
            "deleted",
            owner_with(OwnerState::Deleted),
            false,
            true,
            vec!["owner"],
        ),
        (
            "blocked",
            owner_with(OwnerState::Blocked),
            false,
            false,
            vec!["owner"],
        ),
        (
            "paused",
            owner_with(OwnerState::PlatformPaused),
            false,
            false,
            vec!["owner"],
        ),
        (
            "active",
            owner_with(OwnerState::Active),
            false,
            false,
            vec!["owner"],
        ),
        (
            "no account row",
            owner_with(OwnerState::Missing),
            false,
            false,
            vec!["owner"],
        ),
        ("no such cluster", Ok(None), false, false, vec!["owner"]),
        (
            "deleted, a platform admin",
            owner_with(OwnerState::Deleted),
            true,
            false,
            vec![],
        ),
    ] {
        let (got, calls) = over!(facts(owner), |state| {
            cluster_hidden_from_caller_db(&state, CLUSTER, &caller(is_admin))
                .await
                .expect(name)
        });
        assert_eq!(got, hidden, "{name}");
        assert_eq!(calls, reads, "{name}: the reads");
    }
}

/// The creator, the Admin, the owner and the platform admin may modify an object of a cluster, a Manager or a Viewer who is not the
/// creator may not, and a caller with no access (a stranger, a creator who left) is refused: `caller_may_modify_cluster_object` over the
/// rank the ladder gives.
#[tokio::test]
async fn the_ownership_rule_reads_the_callers_rank_through_the_port() {
    for (name, facts, is_admin, creator, allowed) in [
        (
            "an Admin who is not the creator",
            member("Admin"),
            false,
            OWNER,
            true,
        ),
        (
            "a Manager who is not the creator",
            member("Manager"),
            false,
            OWNER,
            false,
        ),
        (
            "a Manager who is the creator",
            member("Manager"),
            false,
            CALLER,
            true,
        ),
        (
            "a Viewer who is not the creator",
            member("Viewer"),
            false,
            OWNER,
            false,
        ),
        (
            "a stranger who is the creator (left the cluster)",
            facts(owner_with(OwnerState::Active)),
            false,
            CALLER,
            false,
        ),
        (
            "a platform admin",
            facts(owner_with(OwnerState::Active)),
            true,
            OWNER,
            true,
        ),
    ] {
        let (got, calls) = over!(facts, |state| {
            require_may_modify_cluster_object_db(
                &state,
                CLUSTER,
                creator,
                &caller(is_admin),
                || crate::ApiError::forbidden(0x0000_0001, "denied"),
            )
            .await
            .is_ok()
        });
        assert_eq!(got, allowed, "{name}");
        assert_eq!(
            calls.first(),
            Some(&"owner"),
            "{name}: the rank is the ladder's: {calls:?}"
        );
    }
}

/// Every class of failure of a read, as the port reports it: the pool's 503 with its `Retry-After` for the classes of the wire table of
/// PG2a (no connection 5 s, the server out of resources 5 s, a lock that could not be taken 5 s, a unit to run again 1 s), the helper's own
/// fixed 500 for everything else. The text is the READ's: nine reads, each with the text it had before the move.
#[tokio::test]
async fn a_failed_read_is_the_helpers_own_fixed_500_or_the_pools_503_and_never_an_access_decision()
{
    let classes: [(RepoError, Option<u64>); 9] = [
        (RepoError::Unavailable("held off".into()), Some(5)),
        (RepoError::Overloaded, Some(5)),
        (RepoError::LockNotAvailable, Some(5)),
        (RepoError::Retryable, Some(1)),
        (RepoError::Timeout, None),
        (RepoError::ConnectionLost, Some(1)),
        (RepoError::Internal("sqlstate 42703".into()), None),
        (
            RepoError::Conflict {
                constraint: Some("x".into()),
            },
            None,
        ),
        (
            RepoError::NotWired(vezha_application::NotWired {
                port: "cluster_access",
                operation: "owner",
            }),
            None,
        ),
    ];
    #[derive(Clone, Copy)]
    enum Step {
        Owner,
        Member,
        Grant,
    }
    #[derive(Clone, Copy)]
    enum Helper {
        Role,
        Access,
        MemberRole,
        Hidden,
    }
    // (the helper, the read that fails, the text the helper answers with)
    let cases: [(Helper, Step, &str); 9] = [
        (
            Helper::Role,
            Step::Owner,
            "failed to load cluster for role check",
        ),
        (Helper::Role, Step::Member, "failed to load member role"),
        (Helper::Role, Step::Grant, "failed to load access grant"),
        (
            Helper::Access,
            Step::Owner,
            "failed to check cluster owner standing",
        ),
        (
            Helper::Access,
            Step::Member,
            "failed to check cluster access",
        ),
        (
            Helper::Access,
            Step::Grant,
            "failed to check legacy cluster access grants",
        ),
        (
            Helper::MemberRole,
            Step::Owner,
            "failed to check cluster owner standing",
        ),
        (
            Helper::MemberRole,
            Step::Member,
            "failed to get member role",
        ),
        (
            Helper::Hidden,
            Step::Owner,
            "failed to check cluster owner standing",
        ),
    ];
    for (error, retry_after) in classes {
        for (helper, step, text) in cases {
            let mut f = facts(owner_with(OwnerState::Active));
            match step {
                Step::Owner => f.owner = Err(error.clone()),
                Step::Member => f.member = Err(error.clone()),
                Step::Grant => f.grant = Err(error.clone()),
            }
            let (answer, _calls) = over!(f, |state| {
                let who = caller(false);
                match helper {
                    Helper::Role => get_caller_cluster_role_db(&state, CLUSTER, &who)
                        .await
                        .map(|_| ()),
                    Helper::Access => has_cluster_access_db(&state, CLUSTER, OWNER, &who)
                        .await
                        .map(|_| ()),
                    Helper::MemberRole => get_member_role_db(&state, CLUSTER, OWNER, &who)
                        .await
                        .map(|_| ()),
                    Helper::Hidden => cluster_hidden_from_caller_db(&state, CLUSTER, &who)
                        .await
                        .map(|_| ()),
                }
            });
            let refused = answer.expect_err(&format!("{text}: a failed read is no answer"));
            match retry_after {
                Some(seconds) => {
                    assert_eq!(
                        refused.status,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "{text} {error:?}"
                    );
                    assert_eq!(refused.code, 0x0009_0001, "{text} {error:?}");
                    assert_eq!(
                        refused.retry_after_secs(),
                        Some(seconds),
                        "{text} {error:?}"
                    );
                }
                None => {
                    assert_eq!(
                        refused.status,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "{text} {error:?}"
                    );
                    assert_eq!(refused.code, 0x00FF_0002, "{text} {error:?}");
                    assert_eq!(refused.message, text, "{error:?}");
                    assert_eq!(refused.retry_after_secs(), None, "{text} {error:?}");
                }
            }
            assert!(
                !format!("{refused:?}").contains("42703"),
                "the SQLSTATE stays in the log"
            );
        }
    }
}

/// The owner read that follows the caller's role check in `remove_cluster_member` and `update_member_role` (it was a `query_one`): a
/// cluster deleted in between is the fixed 500 `failed to load cluster owner`, not a 404 (the request had passed the cluster's own 404
/// with the role); the other failures are the port's classes.
#[tokio::test]
async fn the_owner_read_of_a_membership_change_is_a_500_for_a_cluster_that_vanished() {
    use crate::http::clusters::cluster_owner_for_membership_change;
    let script = Script::new(facts(owner_with(OwnerState::Active)));
    let state = state_over(script.clone()).await;
    assert_eq!(
        cluster_owner_for_membership_change(&state, CLUSTER)
            .await
            .ok(),
        Some(OWNER)
    );
    assert_eq!(script.calls(), vec!["directory.owner"]);

    for (name, owner, status, retry_after) in [
        (
            "vanished",
            Ok(None),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
        ),
        (
            "no connection",
            Err(RepoError::Unavailable("pool exhausted".into())),
            StatusCode::SERVICE_UNAVAILABLE,
            Some(5),
        ),
        (
            "a deadlock victim",
            Err(RepoError::Retryable),
            StatusCode::SERVICE_UNAVAILABLE,
            Some(1),
        ),
        (
            "a statement timeout",
            Err(RepoError::Timeout),
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
        ),
    ] {
        let state = state_over(Script::new(facts(owner))).await;
        let refused = cluster_owner_for_membership_change(&state, CLUSTER)
            .await
            .expect_err(name);
        assert_eq!(refused.status, status, "{name}");
        assert_eq!(refused.retry_after_secs(), retry_after, "{name}");
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(
                (refused.code, refused.message.as_str()),
                (0x00FF_0002, "failed to load cluster owner"),
                "{name}"
            );
        }
    }
}

// ---- VEZHA-35 PG2c-1: the membership helper and the server lookups, over the same script ----------------------------------------

const SERVER: Uuid = Uuid::from_u128(0x5E);

/// The ladder of `has_cluster_membership`: which reads it makes, in which order, and where it stops. (It was four statements of
/// the request's connection with an undefined-table fallback; it is the port's three methods now, the hidden-owner read and the owner
/// read being ONE `owner` call.)
#[tokio::test]
async fn the_membership_helper_reads_the_owner_then_the_member_row_then_the_grant_and_stops_where_the_answer_is_known()
 {
    let hidden = facts(owner_with(OwnerState::Deleted));
    let mut hidden_but_member = hidden.clone();
    hidden_but_member.member = Ok(Some("Admin".into()));
    let mut member = facts(owner_with(OwnerState::Active));
    member.member = Ok(Some("Viewer".into()));
    let mut granted = facts(owner_with(OwnerState::Active));
    granted.grant = Ok(true);
    let mut the_caller_owns = facts(owner_with(OwnerState::Active));
    the_caller_owns.owner = Ok(Some(ClusterOwner {
        id: CALLER,
        state: OwnerState::Active,
    }));
    // a deleted owner hides the cluster from its own maker too (the rule is the first one)
    let mut deleted_caller_owns = facts(owner_with(OwnerState::Deleted));
    deleted_caller_owns.owner = Ok(Some(ClusterOwner {
        id: CALLER,
        state: OwnerState::Deleted,
    }));
    let mut blocked_owner = facts(owner_with(OwnerState::Blocked));
    blocked_owner.member = Ok(Some("Viewer".into()));
    let mut paused_owner = facts(owner_with(OwnerState::PlatformPaused));
    paused_owner.member = Ok(Some("Viewer".into()));
    let mut admin_and_deleted_owner = hidden.clone();
    admin_and_deleted_owner.member = Ok(Some("Viewer".into()));
    // (name, facts, is_admin, the answer, the reads)
    type Case = (&'static str, Facts, bool, bool, Vec<&'static str>);
    let cases: Vec<Case> = vec![
        (
            "the caller is the owner",
            the_caller_owns.clone(),
            false,
            true,
            vec!["owner"],
        ),
        (
            "a platform admin who owns it",
            the_caller_owns,
            true,
            true,
            vec!["owner"],
        ),
        (
            "a member",
            member,
            false,
            true,
            vec!["owner", "member_role"],
        ),
        (
            "a grant holder",
            granted,
            false,
            true,
            vec!["owner", "member_role", "holds_grant"],
        ),
        (
            "a stranger",
            facts(owner_with(OwnerState::Active)),
            false,
            false,
            vec!["owner", "member_role", "holds_grant"],
        ),
        (
            "a blocked owner hides nothing",
            blocked_owner,
            false,
            true,
            vec!["owner", "member_role"],
        ),
        (
            "a paused owner hides nothing",
            paused_owner,
            false,
            true,
            vec!["owner", "member_role"],
        ),
        (
            "a deleted owner hides the cluster from a member",
            hidden_but_member,
            false,
            false,
            vec!["owner"],
        ),
        (
            "a deleted owner hides it from a stranger",
            hidden,
            false,
            false,
            vec!["owner"],
        ),
        (
            "a deleted owner hides it from its maker",
            deleted_caller_owns,
            false,
            false,
            vec!["owner"],
        ),
        // a platform admin is not refused by the rule (the gate that lets admins in comes first and reads nothing; asked directly
        // the helper falls through to the member row, as it did)
        (
            "a platform admin and a deleted owner: the rule does not refuse him",
            admin_and_deleted_owner,
            true,
            true,
            vec!["owner", "member_role"],
        ),
        (
            "a cluster that is not there",
            facts(Ok(None)),
            false,
            false,
            vec!["owner", "member_role", "holds_grant"],
        ),
    ];
    for (name, f, is_admin, expected, expected_calls) in cases {
        let (answer, calls) = over!(f.clone(), |state| {
            has_cluster_membership(&state, CLUSTER, &caller(is_admin)).await
        });
        assert_eq!(answer.unwrap(), expected, "{name}");
        assert_eq!(calls, expected_calls, "{name}");
    }
}

/// A read that FAILS stops the ladder at the failure and is the failure of the request (VEZHA-35 PG2c-1b, PG2c-1 QA F-1: the request
/// gates' `Deny` used to fold it into "no access" and the watchdog's `Surface` gave it up; the one behaviour is the second now): the
/// pool's own 503 for a connection that could not be had, the fixed 500 `ERR_MEMBERSHIP_LOOKUP_FAILED` for a statement that failed. A
/// failed read is never "access" and never "no access" (the classes of each gate are pinned by
/// `a_failed_gate_read_is_the_failure_of_the_request_never_no_access_and_never_access`; this one pins WHICH reads were made).
#[tokio::test]
async fn a_failed_membership_read_stops_the_reads_at_the_failure_and_is_never_access() {
    let classes: Vec<(RepoError, bool)> = vec![
        (RepoError::Unavailable("pool full".into()), true),
        (RepoError::Overloaded, true),
        (RepoError::LockNotAvailable, true),
        (RepoError::Retryable, true),
        (RepoError::Timeout, false),
        (RepoError::ConnectionLost, true),
        (RepoError::Internal("sqlstate 42703".into()), false),
    ];
    #[derive(Clone, Copy, Debug)]
    enum Read {
        Owner,
        Member,
        Grant,
    }
    for (error, pool_refusal) in classes {
        for read in [Read::Owner, Read::Member, Read::Grant] {
            // the facts that WOULD let the caller in, if the read had answered: a member and a grant holder behind a failed owner
            // read, a grant holder behind a failed member read (a read that fails open would be `true`)
            let mut f = facts(owner_with(OwnerState::Active));
            let expected_reads: Vec<&str> = match read {
                Read::Owner => {
                    f.owner = Err(error.clone());
                    f.member = Ok(Some("Admin".into()));
                    f.grant = Ok(true);
                    vec!["owner"]
                }
                Read::Member => {
                    f.member = Err(error.clone());
                    f.grant = Ok(true);
                    vec!["owner", "member_role"]
                }
                Read::Grant => {
                    f.grant = Err(error.clone());
                    vec!["owner", "member_role", "holds_grant"]
                }
            };
            let (answer, calls) = over!(f, |state| {
                has_cluster_membership(&state, CLUSTER, &caller(false)).await
            });
            assert_eq!(
                calls, expected_reads,
                "{read:?} {error:?} stops at the failure"
            );
            let refusal = answer.expect_err(&format!(
                "{read:?} {error:?}: the failure, never a verdict on the caller"
            ));
            if pool_refusal {
                assert_eq!(
                    refusal.status,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{read:?} {error:?}"
                );
                assert_eq!(refusal.code, 0x0009_0001, "{read:?} {error:?}");
            } else {
                assert_eq!(
                    refusal.status,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{read:?} {error:?}"
                );
                assert_eq!(
                    refusal.code,
                    crate::codes::ERR_MEMBERSHIP_LOOKUP_FAILED,
                    "{read:?} {error:?}"
                );
                assert_eq!(refusal.message, "database error");
            }
            assert!(
                !format!("{refusal:?}").contains("42703"),
                "the SQLSTATE stays in the log"
            );
        }
    }
}

/// The cluster of a server: found, not found (the 404 of every server route), a path that names another cluster (the same 404), and a
/// failed read (the pool's 503 for the classes of the wire table, the fixed 500 `0x00030023` for the others).
#[tokio::test]
async fn the_server_lookup_is_the_cluster_of_the_row_or_the_routes_404_and_a_failed_read_is_never_a_cluster()
 {
    let ask = |path: Option<String>, server: Result<Option<Uuid>, RepoError>| async move {
        let script = Script::new(facts(owner_with(OwnerState::Active)));
        *script.server.lock().unwrap() = server;
        let state = state_over(script.clone()).await;
        let answer = lookup_server_cluster(&state, SERVER, path.as_deref()).await;
        (answer, script.calls())
    };
    let (answer, calls) = ask(None, Ok(Some(CLUSTER))).await;
    assert_eq!(answer.unwrap(), CLUSTER);
    assert_eq!(calls, vec!["server_cluster"]);
    let (answer, _) = ask(Some(CLUSTER.to_string()), Ok(Some(CLUSTER))).await;
    assert_eq!(
        answer.unwrap(),
        CLUSTER,
        "the path names the server's own cluster"
    );
    for other in [
        Uuid::from_u128(0xBB).to_string(),
        "not-a-uuid".to_string(),
        String::new(),
    ] {
        let (answer, _) = ask(Some(other.clone()), Ok(Some(CLUSTER))).await;
        let refused = answer.expect_err(&format!(
            "path {other:?}: another cluster's server is not found"
        ));
        assert_eq!(
            (refused.status, refused.code, refused.message.as_str()),
            (
                StatusCode::NOT_FOUND,
                crate::codes::ERR_SERVER_NOT_FOUND,
                "Server not found"
            ),
            "path {other:?}"
        );
    }
    let (answer, _) = ask(None, Ok(None)).await;
    let refused = answer.expect_err("no such server");
    assert_eq!(
        (refused.status, refused.code, refused.message.as_str()),
        (
            StatusCode::NOT_FOUND,
            crate::codes::ERR_SERVER_NOT_FOUND,
            "Server not found"
        )
    );
    // a failed read
    for (error, status, code, retry_after) in [
        (
            RepoError::Unavailable("pool full".into()),
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(5),
        ),
        (
            RepoError::LockNotAvailable,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(5),
        ),
        (
            RepoError::Retryable,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(1),
        ),
        (
            RepoError::Timeout,
            StatusCode::INTERNAL_SERVER_ERROR,
            0x0003_0023,
            None,
        ),
        // (PG2c-2, PG2c-1b QA F-2: a connection cut under a READ is the retryable 503 with `Retry-After: 1`)
        (
            RepoError::ConnectionLost,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(1),
        ),
        (
            RepoError::Internal("sqlstate 42703".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
            0x0003_0023,
            None,
        ),
    ] {
        let (answer, _) = ask(None, Err(error.clone())).await;
        let refused = answer.expect_err("a failed read");
        assert_eq!(
            (refused.status, refused.code, refused.retry_after_secs()),
            (status, code, retry_after),
            "{error:?}"
        );
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(refused.message, "database error", "{error:?}");
        }
        assert!(!format!("{refused:?}").contains("42703"));
    }
}

/// PG2b QA F-5 (the plant `unwrap_or(1)` of `server_role_rank` survived 72 tests): a caller with NO role ranks LAST, never as an
/// Owner. Reachable only in the race of F-2 (the member row is there at the membership gate and gone when the role is read), which
/// this test makes by script: the first `member_role` answers `Viewer`, the next ones nothing.
#[tokio::test]
async fn a_caller_whose_member_row_vanishes_between_the_gate_and_the_role_ranks_last() {
    assert_eq!(rank_of_a_caller_with_no_role_last(None), u8::MAX);
    assert_eq!(rank_of_a_caller_with_no_role_last(Some(2)), 2);
    let script = Script::new(facts(owner_with(OwnerState::Active)));
    script
        .member_first
        .lock()
        .unwrap()
        .push_back(Ok(Some("Viewer".into())));
    let state = state_over(script.clone()).await;
    let (cluster, rank) = server_role_rank(&state, SERVER, &caller(false))
        .await
        .expect("the gate let the caller in");
    assert_eq!(cluster, CLUSTER);
    assert_eq!(
        rank,
        u8::MAX,
        "no role: the last rank, which no gate admits"
    );
    assert!(rank > cluster_role_rank("Admin") && rank > cluster_role_rank("Owner"));
    assert_eq!(
        script.calls(),
        // the server's cluster, the gate (the owner, the member row: found), then the role ladder (the owner, the member row: gone,
        // the grant: none)
        vec![
            "server_cluster",
            "owner",
            "member_role",
            "owner",
            "member_role",
            "holds_grant"
        ]
    );
    // the same caller with the row in place ranks as its role
    let script = Script::new({
        let mut f = facts(owner_with(OwnerState::Active));
        f.member = Ok(Some("Manager".into()));
        f
    });
    let state = state_over(script).await;
    let (_, rank) = server_role_rank(&state, SERVER, &caller(false))
        .await
        .unwrap();
    assert_eq!(rank, cluster_role_rank("Manager"));
    // the gate itself answers what the membership says: an outsider is the 403 of every server route, a platform admin reads no
    // membership
    let script = Script::new(facts(owner_with(OwnerState::Active)));
    let state = state_over(script).await;
    let refused = verify_server_access(&state, SERVER, &caller(false))
        .await
        .expect_err("an outsider");
    assert_eq!(
        (refused.status, refused.code),
        (
            StatusCode::FORBIDDEN,
            crate::http::access::ERR_NO_ACCESS_TO_SERVER
        )
    );
    let script = Script::new(facts(owner_with(OwnerState::Active)));
    let state = state_over(script.clone()).await;
    assert_eq!(
        verify_server_access(&state, SERVER, &caller(true))
            .await
            .unwrap(),
        CLUSTER
    );
    assert_eq!(
        script.calls(),
        vec!["server_cluster"],
        "a platform admin reads the server's cluster and nothing else"
    );
}

/// PG2b QA F-5 (the plant `unwrap_or(1)` of `server_role_rank` survived 72 tests): a caller the role ladder found NO role for ranks
/// LAST, which no gate admits, never as an Owner. (The race that reaches it, a member row removed between the membership gate and the
/// role read, is scripted in `a_caller_whose_member_row_vanishes_between_the_gate_and_the_role_ranks_last` once the gate reads through the
/// port; this pins the rule and its two sister predicates.)
#[test]
fn a_caller_with_no_role_ranks_last_and_passes_no_gate() {
    assert_eq!(rank_of_a_caller_with_no_role_last(None), u8::MAX);
    for rank in [1u8, 2, 3, 4] {
        assert_eq!(rank_of_a_caller_with_no_role_last(Some(rank)), rank);
    }
    assert!(rank_of_a_caller_with_no_role_last(None) > cluster_role_rank("Viewer"));
    assert!(!caller_may_mint_otp(None));
    assert!(!caller_may_create_cluster_objects(None));
    assert!(caller_may_mint_otp(rank("Admin")));
    assert!(caller_may_create_cluster_objects(rank("Manager")));
}

/// VEZHA-35 PG2c-1b (the plant `unwrap_or(Some(0))` on the ladder's read survived every test of the first plant batches): the role LADDER
/// of a gate (`server_role_rank`, `verify_server_role`) reads the owner and the role AFTER the membership gate has let the caller in. A
/// read that answers at the gate and FAILS at the ladder is the failure of the request: never a rank (the plant made it an Owner's, an
/// admission to every role gate), never "no role" (a refusal that a member would read as a revoked right).
#[tokio::test]
async fn a_read_that_fails_at_the_role_ladder_after_the_gate_let_the_caller_in_is_the_failure_not_a_rank()
 {
    for (error, status) in [
        (
            RepoError::Unavailable("pool full".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (RepoError::LockNotAvailable, StatusCode::SERVICE_UNAVAILABLE),
        (
            RepoError::Internal("sqlstate 42703".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        for failing in ["the ladder's owner read", "the ladder's member read"] {
            let script = Script::new(facts(owner_with(OwnerState::Active)));
            {
                // the gate: the owner read and the member row ANSWER (a Viewer)
                script
                    .owner_first
                    .lock()
                    .unwrap()
                    .push_back(owner_with(OwnerState::Active));
                let mut member = script.member_first.lock().unwrap();
                member.push_back(Ok(Some("Viewer".into())));
                if failing == "the ladder's member read" {
                    // the ladder: the owner read answers, the member row fails
                    drop(member);
                    script
                        .owner_first
                        .lock()
                        .unwrap()
                        .push_back(owner_with(OwnerState::Active));
                    script
                        .member_first
                        .lock()
                        .unwrap()
                        .push_back(Err(error.clone()));
                } else {
                    // the ladder: the owner read fails
                    script
                        .owner_first
                        .lock()
                        .unwrap()
                        .push_back(Err(error.clone()));
                }
            }
            let state = state_over(script.clone()).await;
            let ranked = server_role_rank(&state, SERVER, &caller(false)).await;
            let refusal = ranked.expect_err(&format!(
                "{failing} fails with {error:?}: the failure of the request, never a rank"
            ));
            assert_eq!(refusal.status, status, "{failing} {error:?}");
            assert!(
                !format!("{refusal:?}").contains("42703"),
                "the SQLSTATE stays in the log"
            );
        }
    }
}

/// VEZHA-35 PG2c-1b: the redaction gate of the live-telemetry stream (`caller_sees_full_command_lines`: full process command lines for an
/// Owner or an Admin, redacted for a Manager or a Viewer) stands on the same reads. A read that fails is the failure of the request, and
/// in particular is never "yes, show the command lines" (the plant that folded it into `true` survived every test of the PG2c-1b
/// first batch: command lines carry credentials) and never "no" either (a member of the cluster would get a stream redacted by a lock).
/// A caller whose reads answer keeps the answers of the gate (`server_role_gate_tests`).
#[tokio::test]
async fn a_failed_read_of_the_redaction_gate_is_the_failure_of_the_request_never_the_command_lines()
{
    use crate::http::telemetry_live::caller_sees_full_command_lines;
    for (error, status) in [
        (
            RepoError::Unavailable("pool full".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (RepoError::LockNotAvailable, StatusCode::SERVICE_UNAVAILABLE),
        (
            RepoError::Internal("sqlstate 42703".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        // the server's cluster read, the owner read, the member row, the grant, and the second owner read of the role ladder
        for failing in ["server_cluster", "owner", "member_role", "holds_grant"] {
            let mut f = facts(owner_with(OwnerState::Active));
            f.member = Ok(Some("Admin".into()));
            f.grant = Ok(true);
            match failing {
                "owner" => f.owner = Err(error.clone()),
                "member_role" => {
                    f.owner = owner_with(OwnerState::Active);
                    f.member = Err(error.clone());
                }
                "holds_grant" => {
                    f.member = Ok(None);
                    f.grant = Err(error.clone());
                }
                _ => {}
            }
            let script = Script::new(f);
            if failing == "server_cluster" {
                *script.server.lock().unwrap() = Err(error.clone());
            }
            let state = state_over(script).await;
            let answer = caller_sees_full_command_lines(&state, SERVER, &caller(false)).await;
            let refusal = answer.expect_err(&format!(
                "{failing} fails with {error:?}: the failure of the request, not a yes and not a no"
            ));
            assert_eq!(refusal.status, status, "{failing} {error:?}");
        }
    }
    // the same facts answered: an Admin member sees the command lines, a Viewer does not
    for (role, expected) in [("Admin", true), ("Viewer", false)] {
        let script = Script::new(member(role));
        let state = state_over(script).await;
        assert_eq!(
            caller_sees_full_command_lines(&state, SERVER, &caller(false))
                .await
                .unwrap(),
            expected,
            "{role}"
        );
    }
}

/// VEZHA-35 PG2c-1b, F-1 of the PG2c-1 QA (written FIRST, red on `b769d566`): **a gate read that FAILS is never an answer about the
/// caller**. The membership helper under `Deny` folded every failure (a refused pool checkout, a lock that could not be taken, a
/// statement that failed) into "no access", so a legitimate member of a cluster was told "No access to this server" (403) where the
/// route owed a 503 to retry: the reads of the gates moved to a pool that a crowd can refuse. A failed read is the failure of the request:
/// the pool's 503 `0x00090001` with its `Retry-After` for the classes of the wire table, the fixed 500 `ERR_MEMBERSHIP_LOOKUP_FAILED`
/// for the others, from EVERY gate that stands on the helper (the request gates, the tunnel upgrades, the role ladder), for a member
/// and for an outsider alike (the answer says nothing about who the caller is), and never `Ok(true)`.
#[tokio::test]
async fn a_failed_gate_read_is_the_failure_of_the_request_never_no_access_and_never_access() {
    // (the failure, the status, the code, the Retry-After of the answer)
    let classes: Vec<(RepoError, StatusCode, u64, Option<u64>)> = vec![
        (
            RepoError::Unavailable("pool full".into()),
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(5),
        ),
        (
            RepoError::Overloaded,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(5),
        ),
        (
            RepoError::LockNotAvailable,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(5),
        ),
        (
            RepoError::Retryable,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(1),
        ),
        (
            RepoError::Timeout,
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::codes::ERR_MEMBERSHIP_LOOKUP_FAILED,
            None,
        ),
        // (PG2c-2, PG2c-1b QA F-2: a connection cut under a READ is the retryable 503 with `Retry-After: 1`)
        (
            RepoError::ConnectionLost,
            StatusCode::SERVICE_UNAVAILABLE,
            0x0009_0001,
            Some(1),
        ),
        (
            RepoError::Internal("sqlstate 42703".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::codes::ERR_MEMBERSHIP_LOOKUP_FAILED,
            None,
        ),
    ];
    #[derive(Clone, Copy, Debug)]
    enum Read {
        Owner,
        Member,
        Grant,
    }
    for (error, status, code, retry_after) in classes {
        for read in [Read::Owner, Read::Member, Read::Grant] {
            // the facts of a LEGITIMATE member (a member row, a grant) behind each failing read: whatever answers, the caller is a member
            // and must never be told otherwise; an outsider's facts (nothing) behind the same failure: also no verdict
            for (who, member_row) in [("a member", true), ("an outsider", false)] {
                let mut f = facts(owner_with(OwnerState::Active));
                f.member = Ok(member_row.then(|| "Viewer".to_string()));
                f.grant = Ok(member_row);
                match read {
                    Read::Owner => f.owner = Err(error.clone()),
                    Read::Member => f.member = Err(error.clone()),
                    Read::Grant => {
                        f.member = Ok(None);
                        f.grant = Err(error.clone());
                    }
                }
                let label = format!("{who}, the {read:?} read fails with {error:?}");
                // the gates that stand on the membership helper
                let (membership, _) = over!(f.clone(), |state| {
                    has_cluster_membership(&state, CLUSTER, &caller(false)).await
                });
                let (gate, _) = over!(f.clone(), |state| {
                    verify_server_access(&state, SERVER, &caller(false)).await
                });
                let (ladder, _) = over!(f.clone(), |state| {
                    server_role_rank(&state, SERVER, &caller(false)).await
                });
                let answers = [
                    ("the helper", membership.map(|_| ())),
                    ("verify_server_access", gate.map(|_| ())),
                    ("server_role_rank", ladder.map(|_| ())),
                ];
                for (name, answer) in answers {
                    let refusal = answer.expect_err(&format!(
                        "{label}: {name} must give the failure up, not answer about the caller"
                    ));
                    assert_eq!(
                        (refusal.status, refusal.code, refusal.retry_after_secs()),
                        (status, code, retry_after),
                        "{label}: {name}"
                    );
                    assert!(
                        !format!("{refusal:?}").contains("42703"),
                        "{label}: the SQLSTATE stays in the log"
                    );
                }
            }
        }
    }
}
