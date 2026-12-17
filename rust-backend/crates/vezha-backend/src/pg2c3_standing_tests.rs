//! VEZHA-35 PG2c-3: the account standing behind the access port (plain tier: a SCRIPTED port, no database), and the status of a read that
//! fails (the F-2 of the PG2c-2 QA).
//!
//! `read_account_standing` (behind every authenticated request, the sign-in family and the session watchdog's tick) and the four reads of
//! the platform admin's routes that ask the same question about a TARGET user (`create_geo_block_by_user`, `change_user_role`, the
//! peer-admin guard `target_is_platform_admin`, `customer_is_actionable`) read the account through `ClusterAccess::account_standing` on the
//! DIRECTORY pool, one checkout, where `owner_standing::read_user` ran the statement on a connection of the in-tree pool.
//!
//! What the tests pin:
//!
//! * a read that FAILS, of every class (the ten classes of the matrix of the PG2c-1b QA, the one that is not wired, a refused checkout),
//!   is the REFUSAL of the request with the answer the auth family always gave for an account that cannot be read: 503 `0x00010028`,
//!   `Retry-After: 5`, a fixed text, for every rule and every wrapper; NEVER a pass (not "live", not "missing") and never a 403 that
//!   names the account; the failure text is for the log;
//! * a read that answers is judged by the one rule (`account_row_for`): deleted and blocked refuse, a paused non-admin refuses under
//!   `PausedRule::Refuse` and passes under `Allow`, a platform admin is never refused for a pause, no row is `Missing`; ONE port call
//!   per read (a pool of ONE connection would deadlock a nested checkout: the adapter pins it, here the number of calls is counted);
//!   the in-tree pool is not asked (the state's pool has no database behind it and the read answers);
//! * the platform admin's helpers: every failure of the read is the failure of the request (the pool's 503 `0x00090001` with its
//!   `Retry-After` for a refused checkout, a lock, a unit to retry and a cut connection; the fixed 500 `0x00FF0002` with the route's own
//!   text for any other), never "not a platform admin", never "no such user", never "actionable";
//! * the F-2 of the PG2c-2 QA: no handler of `src/http/**` maps the failure of a READ of the cluster directory, the access port or the
//!   favourites' ownership with `repo_api_error` (the fixed 500 for a cut connection): a source scan.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use uuid::Uuid;
use vezha_application::{ClusterAccess, ClusterOwner, NotWired, Ports, RepoError};
use vezha_domain::access::{OwnerStanding, OwnerState};
use vezha_domain::policy::LicenceFacts;

use crate::AppState;
use crate::auth_db_outage_tests::capture_warnings;
use crate::http::api_error::ApiError;
use crate::http::auth_support::{
    AccountRow, PausedRule, read_account_standing, reject_by_standing, reject_if_blocked_or_deleted,
};
use crate::http::platform_admin_ops::{
    account_standing_of, change_user_role, customer_is_actionable,
    refuse_if_target_is_platform_admin, target_is_platform_admin,
};

const USER: Uuid = Uuid::from_u128(0xA1);

/// The ten classes of a failed read (the matrix of the PG2c-1b QA), a call that is not wired, and a refused checkout.
fn classes() -> Vec<RepoError> {
    vec![
        RepoError::Unavailable("pool full secret_pool_detail".into()),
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
        RepoError::NotWired(NotWired {
            port: "cluster_access",
            operation: "account_standing",
        }),
    ]
}

/// A scripted access port: `account_standing` answers what the test says; every other read is a failure (a reader that asks what it
/// should not is red); every call is recorded.
struct Script {
    standing: Mutex<Result<Option<OwnerStanding>, RepoError>>,
    calls: Mutex<Vec<&'static str>>,
}

impl Script {
    fn answering(standing: Result<Option<OwnerStanding>, RepoError>) -> Arc<Script> {
        Arc::new(Script {
            standing: Mutex::new(standing),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn unexpected(&self, call: &'static str) -> RepoError {
        self.calls.lock().unwrap().push(call);
        RepoError::Internal(format!("{call}: the standing reads ask nothing else"))
    }
}

#[tonic::async_trait]
impl ClusterAccess for Script {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        Err(self.unexpected("owner"))
    }
    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        Err(self.unexpected("member_role"))
    }
    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        Err(self.unexpected("holds_grant"))
    }
    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(self.unexpected("server_cluster"))
    }
    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        Err(self.unexpected("server_paused"))
    }
    async fn server_licences(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        Err(self.unexpected("server_licences"))
    }
    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        Err(self.unexpected("licence_of_server_owner"))
    }
    async fn account_standing(&self, _user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        self.calls.lock().unwrap().push("account_standing");
        self.standing.lock().unwrap().clone()
    }
}

/// The access port of a real adapter over the database at `url` (a pool of `size` connections, no bounds of its own: the tests that need
/// the production bounds build the configuration through the composition root). A fake endpoint
/// (`db_fault_harness::FaultyPostgres`) stands in for the database of the tests that make a tick wait for an answer that never comes:
/// since VEZHA-35 PG2c-3 every read of a tick (the account's included) is a call of this port, not a statement on the in-tree pool.
pub(crate) fn adapter_on(url: &str, size: usize) -> Arc<dyn ClusterAccess> {
    let mut config =
        vezha_adapter_postgres::PgConfig::new(url, size).expect("a usable connection string");
    // no hold-off after a failed connect, as the in-tree pool's in a test build (`pg_pool::RECONNECT_BACKOFF` is ZERO under `cfg(test)`, 3 s
    // in the product): the tests that make a tick give up and ask the next one need the next call to dial at once
    config.reconnect_backoff = std::time::Duration::ZERO;
    Arc::new(vezha_adapter_postgres::PgClusterAccess::new(
        vezha_adapter_postgres::PgPool::build(&config).expect("the access pool"),
    ))
}

/// An access port whose EVERY read fails with `error` (the account's included): the port of a test that needs the account read to
/// fail the way a database's statement does, under a state whose in-tree pool is of the test's own making.
pub(crate) struct AllFail {
    pub(crate) error: RepoError,
}

#[tonic::async_trait]
impl ClusterAccess for AllFail {
    async fn owner(&self, _cluster: Uuid) -> Result<Option<ClusterOwner>, RepoError> {
        Err(self.error.clone())
    }
    async fn member_role(&self, _cluster: Uuid, _user: Uuid) -> Result<Option<String>, RepoError> {
        Err(self.error.clone())
    }
    async fn holds_grant(&self, _cluster: Uuid, _user: Uuid) -> Result<bool, RepoError> {
        Err(self.error.clone())
    }
    async fn server_cluster(&self, _server: Uuid) -> Result<Option<Uuid>, RepoError> {
        Err(self.error.clone())
    }
    async fn server_paused(&self, _server: Uuid) -> Result<Option<bool>, RepoError> {
        Err(self.error.clone())
    }
    async fn server_licences(&self, _server: Uuid) -> Result<Option<LicenceFacts>, RepoError> {
        Err(self.error.clone())
    }
    async fn licence_of_server_owner(
        &self,
        _server: Uuid,
        _licence: Uuid,
    ) -> Result<Option<bool>, RepoError> {
        Err(self.error.clone())
    }
    async fn account_standing(&self, _user: Uuid) -> Result<Option<OwnerStanding>, RepoError> {
        Err(self.error.clone())
    }
}

/// A real state over a pool with NO database behind it (the in-tree pool refuses every checkout), whose access port is `script`.
async fn state_over(script: Arc<Script>) -> Arc<AppState> {
    let app = crate::http_harness::TestApp::unconnected().await;
    let mut state = (*app.state).clone();
    state.ports = Arc::new(Ports {
        cluster_access: script,
        ..(*state.ports).clone()
    });
    Arc::new(state)
}

fn standing(state: OwnerState, is_admin: bool) -> OwnerStanding {
    OwnerStanding { state, is_admin }
}

fn refusal(err: &ApiError) -> (StatusCode, u64) {
    (err.status, err.code)
}

// -- the standing of every authenticated request ----------------------------------------------------------------------------------

/// A read that cannot be answered refuses the request, whatever the class, the rule and the wrapper: the family's 503, a fixed text and
/// `Retry-After: 5`; the cause is in the log (a `warn`), the body has none of it.
#[tokio::test]
async fn a_standing_that_cannot_be_read_is_the_503_of_the_family_for_every_class_rule_and_wrapper()
{
    for error in classes() {
        for rule in [PausedRule::Refuse, PausedRule::Allow] {
            let script = Script::answering(Err(error.clone()));
            let state = state_over(script.clone()).await;
            let (log, _guard) = capture_warnings();
            let direct = read_account_standing(&state, &USER, rule).await;
            let wrapped = reject_by_standing(&state, &USER, rule).await;
            let plain = reject_if_blocked_or_deleted(&state, &USER).await;
            for (what, answer) in [
                ("read_account_standing", direct.map(|_| ())),
                ("reject_by_standing", wrapped),
                ("reject_if_blocked_or_deleted", plain),
            ] {
                let err = answer.expect_err(&format!(
                    "{what} must refuse a request whose account cannot be read ({error:?}, {rule:?})"
                ));
                assert_eq!(
                    refusal(&err),
                    (StatusCode::SERVICE_UNAVAILABLE, 0x0001_0028),
                    "{what}: {error:?}, {rule:?}"
                );
                assert_eq!(err.message, "account status temporarily unavailable");
                assert_eq!(err.retry_after_secs(), Some(5), "{what}: {error:?}");
                assert!(
                    !err.message.contains("secret"),
                    "{what}: no failure text in the body"
                );
            }
            assert_eq!(
                script.calls(),
                vec!["account_standing"; 3],
                "one port call per read, nothing else asked ({error:?}, {rule:?})"
            );
            let text = log.text();
            assert!(
                text.contains("account status lookup"),
                "the refusal is logged: {text}"
            );
        }
    }
}

/// A read that answers is judged by the ONE rule: the decision table of `account_row_for`, through the port.
#[tokio::test]
async fn a_standing_that_is_read_is_judged_by_the_one_rule() {
    for state in [
        OwnerState::Active,
        OwnerState::Deleted,
        OwnerState::Blocked,
        OwnerState::PlatformPaused,
        OwnerState::Missing,
    ] {
        for is_admin in [false, true] {
            for rule in [PausedRule::Refuse, PausedRule::Allow] {
                let script = Script::answering(Ok(Some(standing(state, is_admin))));
                let app_state = state_over(script.clone()).await;
                let answer = read_account_standing(&app_state, &USER, rule).await;
                let expected: Result<AccountRow, (StatusCode, u64)> = match state {
                    OwnerState::Missing => Ok(AccountRow::Missing),
                    OwnerState::Deleted => Err((StatusCode::FORBIDDEN, 0x0001_0016)),
                    OwnerState::Blocked => Err((StatusCode::FORBIDDEN, 0x0001_0017)),
                    OwnerState::PlatformPaused if rule == PausedRule::Refuse && !is_admin => {
                        Err((StatusCode::FORBIDDEN, 0x0001_0029))
                    }
                    OwnerState::PlatformPaused | OwnerState::Active => {
                        Ok(AccountRow::Stored { is_admin })
                    }
                };
                match (answer, expected) {
                    (Ok(row), Ok(want)) => {
                        assert_eq!(row, want, "{state:?} admin {is_admin} {rule:?}")
                    }
                    (Err(err), Err(want)) => {
                        assert_eq!(refusal(&err), want, "{state:?} admin {is_admin} {rule:?}")
                    }
                    (got, want) => panic!(
                        "{state:?} admin {is_admin} {rule:?}: answered {:?}, the rule says {want:?}",
                        got.map_err(|e| refusal(&e))
                    ),
                }
                assert_eq!(script.calls(), vec!["account_standing"]);
            }
        }
    }
}

/// No row is `Missing` (it passes the request: nothing marks the account blocked; the watchdog reads it as "no platform authority"),
/// for either rule, and is NOT the failure of a read.
#[tokio::test]
async fn an_account_that_is_not_there_is_missing_and_passes_the_request() {
    for rule in [PausedRule::Refuse, PausedRule::Allow] {
        let script = Script::answering(Ok(None));
        let state = state_over(script.clone()).await;
        assert_eq!(
            read_account_standing(&state, &USER, rule)
                .await
                .map_err(|e| refusal(&e)),
            Ok(AccountRow::Missing)
        );
        assert_eq!(script.calls(), vec!["account_standing"]);
    }
}

// -- the platform admin's reads of a target user ----------------------------------------------------------------------------------

/// The status of the failure of a read of the platform admin's helpers: the pool's 503 for the five transient classes (with the
/// `Retry-After` of the class), the fixed 500 for the others.
fn helper_status(error: &RepoError) -> (StatusCode, u64, Option<u64>) {
    match error {
        RepoError::Unavailable(_) | RepoError::Overloaded | RepoError::LockNotAvailable => {
            (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(5))
        }
        RepoError::Retryable | RepoError::ConnectionLost => {
            (StatusCode::SERVICE_UNAVAILABLE, 0x0009_0001, Some(1))
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, 0x00FF_0002, None),
    }
}

fn shown(err: &ApiError) -> (StatusCode, u64, Option<u64>) {
    (err.status, err.code, err.retry_after_secs())
}

/// Every failure of the read is the failure of the request, for every helper: never "not a platform admin" (the peer-admin guard fails
/// CLOSED), never "no such user", never "actionable".
#[tokio::test]
async fn a_failed_read_of_a_target_user_is_the_failure_of_the_request_never_a_decision() {
    for error in classes() {
        let want = helper_status(&error);
        let script = Script::answering(Err(error.clone()));
        let state = state_over(script.clone()).await;
        let err = account_standing_of(&state, &USER, "the route's text")
            .await
            .expect_err("a failed read");
        assert_eq!(shown(&err), want, "account_standing_of: {error:?}");
        if want.0 == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(err.message, "the route's text", "{error:?}");
        } else {
            assert_eq!(err.message, "database temporarily unavailable", "{error:?}");
        }
        assert!(
            !err.message.contains("secret"),
            "no failure text in the body"
        );
        let err = target_is_platform_admin(&state, USER)
            .await
            .expect_err("the peer-admin read fails closed");
        assert_eq!(shown(&err), want, "target_is_platform_admin: {error:?}");
        assert!(!err.message.contains("secret"));
        let err = refuse_if_target_is_platform_admin(&state, USER)
            .await
            .expect_err("the peer-admin refusal is not a pass when the read fails");
        assert_eq!(
            shown(&err),
            want,
            "refuse_if_target_is_platform_admin: {error:?}"
        );
        for customers_only in [true, false] {
            let err =
                customer_is_actionable(&state, USER, customers_only, "failed to read customer")
                    .await
                    .expect_err("a failed read is not 'actionable' and not 'not there'");
            assert_eq!(shown(&err), want, "customer_is_actionable: {error:?}");
            if want.0 == StatusCode::INTERNAL_SERVER_ERROR {
                assert_eq!(err.message, "failed to read customer");
            }
        }
        // the role change: the peer-admin guard reads first (another admin's target), and a change of ONE's own role reads the target
        // once before the identity provider is asked anything: the failure is the failure of the request in both
        let other = Uuid::from_u128(0xB2);
        let err = change_user_role(&state, other, USER, true)
            .await
            .map(|_| ())
            .expect_err("a role change whose guard cannot read");
        assert_eq!(shown(&err), want, "change_user_role (guard): {error:?}");
        if want.0 == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(err.message, "failed to read user role", "{error:?}");
        }
        let err = change_user_role(&state, USER, USER, true)
            .await
            .map(|_| ())
            .expect_err("a role change whose read cannot answer");
        assert_eq!(shown(&err), want, "change_user_role (self): {error:?}");
        if want.0 == StatusCode::INTERNAL_SERVER_ERROR {
            assert_eq!(
                err.message, "failed to read user for role change",
                "{error:?}"
            );
        }
        // (the identity provider was never reached: the scripted port was asked, and only for the account, once per read)
        assert!(
            script
                .calls()
                .iter()
                .all(|call| *call == "account_standing"),
            "only the account is asked: {:?}",
            script.calls()
        );
    }
}

/// The helpers' decisions when the read ANSWERS: a live admin is a platform admin (blocked included: the guard protects the account), a
/// deleted or missing one is not; a customer is actionable when it is live (and, for a block or a delete, not an admin).
#[tokio::test]
async fn the_helpers_decide_from_the_standing_they_are_given() {
    let table = [
        (Some(standing(OwnerState::Active, false)), false, true, true),
        (Some(standing(OwnerState::Active, true)), true, false, true),
        (Some(standing(OwnerState::Blocked, true)), true, false, true),
        (
            Some(standing(OwnerState::PlatformPaused, false)),
            false,
            true,
            true,
        ),
        (
            Some(standing(OwnerState::Deleted, true)),
            false,
            false,
            false,
        ),
        (
            Some(standing(OwnerState::Deleted, false)),
            false,
            false,
            false,
        ),
        (None, false, false, false),
    ];
    for (found, is_admin_target, actionable_customers_only, actionable_any) in table {
        let script = Script::answering(Ok(found));
        let state = state_over(script.clone()).await;
        assert_eq!(
            target_is_platform_admin(&state, USER)
                .await
                .map_err(|e| shown(&e)),
            Ok(is_admin_target),
            "{found:?}"
        );
        assert_eq!(
            refuse_if_target_is_platform_admin(&state, USER)
                .await
                .map_err(|e| refusal(&e)),
            if is_admin_target {
                Err((StatusCode::FORBIDDEN, 0x0008_0042))
            } else {
                Ok(())
            },
            "{found:?}"
        );
        assert_eq!(
            customer_is_actionable(&state, USER, true, "w")
                .await
                .map_err(|e| shown(&e)),
            Ok(actionable_customers_only),
            "{found:?}"
        );
        assert_eq!(
            customer_is_actionable(&state, USER, false, "w")
                .await
                .map_err(|e| shown(&e)),
            Ok(actionable_any),
            "{found:?}"
        );
        assert!(script.calls().iter().all(|c| *c == "account_standing"));
        assert_eq!(script.calls().len(), 4, "one port call per read: {found:?}");
    }
}

// -- F-2: no read of a gate is mapped as a write ----------------------------------------------------------------------------------

/// The reads of the persistence ports (the cluster directory, the access port, the favourites' ownership) whose failure `repo_api_error`
/// must not map (it keeps the fixed 500 for a connection cut under the call; a READ before every side effect answers the retryable
/// 503, `repo_read_api_error`, PG2c-2 QA F-2). The scan is over the non-test sources of `src/http/**`: a `repo_api_error(` within
/// [`WINDOW`] lines after one of these calls is a read mapped as a write.
const READS: &[&str] = &[
    ".owner(",
    ".server_owner(",
    ".member_role(",
    ".holds_grant(",
    ".server_cluster(",
    ".server_paused(",
    ".server_licences(",
    ".licence_of_server_owner(",
    ".account_standing(",
    ".ownership(",
];

const WINDOW: usize = 7;

fn sources(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read the source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            sources(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            into.push(path);
        }
    }
}

/// The reads of `source` (a file outside its tests) that `repo_api_error(` maps, as `line: text`.
fn reads_mapped_as_writes(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]").next().unwrap_or(source);
    let lines: Vec<&str> = code.lines().collect();
    let mut hits = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || !line.contains("repo_api_error(") {
            continue;
        }
        let from = i.saturating_sub(WINDOW);
        if lines[from..i].iter().any(|before| {
            !before.trim_start().starts_with("//") && READS.iter().any(|r| before.contains(r))
        }) {
            hits.push(format!("{}: {}", i + 1, trimmed));
        }
    }
    hits
}

#[test]
fn no_read_of_a_gate_is_mapped_with_the_status_of_a_write() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(
        files.len() > 20,
        "the scan found the sources of the handlers"
    );
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read a source file");
        for hit in reads_mapped_as_writes(&text) {
            found.push(format!("{}:{hit}", file.display()));
        }
    }
    assert!(
        found.is_empty(),
        "a READ of the cluster directory, the access port or the favourites' ownership is mapped with `repo_api_error` (a cut connection \
         is the fixed 500): use `repo_read_api_error` / `cluster_owner_for_route`: {found:#?}"
    );
}

/// The scan's own tests: red on the shape the F-2 left behind, quiet on the read mapped as a read, on a write, on a comment.
#[test]
fn the_read_scan_sees_a_read_mapped_as_a_write() {
    let bad = "let x = state\n    .ports\n    .clusters\n    .owner(id)\n    .await\n    .map_err(|e| repo_api_error(\"failed\", e))?;\n";
    assert_eq!(reads_mapped_as_writes(bad).len(), 1, "{bad}");
    let good = "let x = state\n    .ports\n    .clusters\n    .owner(id)\n    .await\n    .map_err(|e| repo_read_api_error(\"failed\", e))?;\n";
    assert!(reads_mapped_as_writes(good).is_empty());
    let write = "favorites\n    .delete(id, actor, ip)\n    .await\n    .map_err(|e| repo_api_error(\"failed to delete\", e))?;\n";
    assert!(reads_mapped_as_writes(write).is_empty());
    let comment = "// .owner(id) read\n// repo_api_error(\"x\", e)\nlet y = 1;\n";
    assert!(reads_mapped_as_writes(comment).is_empty());
    let far = "let x = state.ports.clusters.owner(id).await?;\nlet a = 1;\nlet b = 1;\nlet c = 1;\nlet d = 1;\nlet e = 1;\nlet f = 1;\nlet g = 1;\nlet h = 1;\nrepo_api_error(\"w\", e)\n";
    assert!(
        reads_mapped_as_writes(far).is_empty(),
        "a write far from the read is not the read's mapping"
    );
}

/// `owner_standing::read_user` is the in-tree statement of the evaluator that sends the notices (`alert_eval`, the agent side, PG2e): no
/// handler, no gate and no watchdog reads an account any more through a connection of the in-tree pool.
#[test]
fn no_handler_reads_an_account_on_the_in_tree_pool() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root.join("http"), &mut files);
    sources(&root.join("mcp"), &mut files);
    files.push(root.join("main.rs"));
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read a source file");
        let code = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for (i, line) in code.lines().enumerate() {
            if !line.trim_start().starts_with("//") && line.contains("owner_standing::read_user(") {
                found.push(format!("{}:{}: {}", file.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "an account is read through `ClusterAccess::account_standing`, not on the in-tree pool: {found:#?}"
    );
}

/// VEZHA-35 PG2c-3 (found by the first full database-tier run, `db_a_blackhole_cannot_hold_the_real_sessions_of_removed_users_past_the_first_tick_that_can_ask`):
/// every read of a session tick is a call of the access port on the directory pool, and a tick that queued behind another
/// caller's failed connect must make an attempt of its own, not adopt the failure (`CallerClass::SessionTick`, the third class of
/// the adapter's gate, the port of the in-tree `TickScope::session_tick` rule of VEZHA-33 S1). The adapter takes the class from
/// the scope the tick runs in, so the tick's body must be inside `as_session_tick`: a tick that is not is a standard caller, and
/// the first tick after an outage can be turned away with a failure it never made.
#[test]
fn the_session_tick_asks_the_access_port_as_a_session_tick() {
    let source = include_str!("http/ws_session.rs").replace("\r\n", "\n");
    let at = source
        .find("pub(crate) async fn session_tick_outcome_within(")
        .expect("the tick");
    let body = &source[at..];
    let body = &body[..body.find("\n}\n").expect("the end of the function")];
    let scoped = body
        .find("vezha_adapter_postgres::as_session_tick(ask_the_session_gates(")
        .expect("the tick's body runs inside `as_session_tick`");
    let bounded = body
        .find("tokio::time::timeout(limit, tick)")
        .expect("the bound of the tick");
    assert!(
        scoped < bounded,
        "the scope is part of the future the bound wraps"
    );
}
