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
    get_caller_cluster_role_db, get_member_role_db, has_cluster_access_db,
    rank_of_a_caller_with_no_role_last, require_may_modify_cluster_object_db,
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
    calls: Mutex<Vec<&'static str>>,
}

impl Script {
    fn new(facts: Facts) -> Arc<Script> {
        Arc::new(Script {
            facts: Mutex::new(facts),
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
        self.facts.lock().unwrap().owner.clone()
    }

    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        self.record("member_role");
        self.facts.lock().unwrap().member.clone()
    }

    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        self.record("holds_grant");
        self.facts.lock().unwrap().grant.clone()
    }

    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        self.record("server_cluster");
        Ok(Some(CLUSTER))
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
        (RepoError::ConnectionLost, None),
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

/// PG2b QA F-5 (the plant `unwrap_or(1)` of `server_role_rank_with` survived 72 tests): a caller the role ladder found NO role for ranks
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
