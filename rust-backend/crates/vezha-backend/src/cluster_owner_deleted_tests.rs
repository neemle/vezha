//! The cluster of a DELETED customer is refused to its members (VEZHA-81, an orchestrator default
//! of the berserk run pending the owner's veto; TESTING.md "VEZHA-81").
//!
//! `DELETE /api/platform-admin/customers/{id}` is a tombstone (`app_users.deleted_at`): clusters,
//! servers, licences and members stay. Until VEZHA-81 the members of the owner's cluster kept using
//! it. Now the ONE membership resolution (`get_caller_cluster_role_db` / `_mem`, and the sibling
//! helpers `has_cluster_access_db`, `get_member_role_db`, `has_cluster_membership_with`,
//! `has_cluster_access`, the list / get / update / my-role / prometheus statements, all through
//! `owner_standing`) answers "no access" for everybody but a platform admin while the owner is
//! deleted, and the access returns the moment `deleted_at` is cleared. Nothing is written.
//!
//! What this module proves:
//! * plain tier: the rule (only `Deleted`), the in-memory path, and the SOURCE GUARD: a function
//!   that reads membership or grants must be on the list below, every one of those must ask the
//!   owner's standing, and every cluster route's handler must reach a helper that does;
//! * database tier: every helper of the resolver, with member roles, a grant holder, a platform
//!   admin and an outsider, for an active, a blocked, a deleted and a restored owner, with the
//!   rows counted before and after; the SQL form of the rule agrees with the Rust form.
//!
//! The HTTP side of the same decision (every cluster-scoped route family, the bytes equal to the
//! outsider's) is `a_deleted_customers_clusters_are_refused_to_their_members_and_kept_for_a_platform_admin`
//! in `http_characterization_admin_tests.rs`.

use super::*;
use crate::cluster_fixture::{in_memory_cluster, in_memory_server};
use crate::http_harness::TestApp;
use crate::owner_standing::OwnerState;
use crate::pg_test_harness::TestDb;

const MAIN_SOURCE: &str = include_str!("main.rs");
const ROUTE_INVENTORY: &str = include_str!("route_inventory.snap");

// ---------------------------------------------------------------------------
// plain tier: the rule
// ---------------------------------------------------------------------------

#[test]
fn only_a_deleted_owner_hides_the_cluster_from_its_members() {
    let now = Some(datetime::now());
    for ((present, deleted, blocked, paused), hides) in [
        ((true, None, None, false), false),
        ((true, None, now, false), false), // blocked stays as today
        ((true, None, None, true), false), // paused stays as today
        ((true, now, None, false), true),
        ((true, now, now, true), true), // deleted wins over blocked
        ((false, None, None, false), false), // missing: the callers' own checks answer
    ] {
        assert_eq!(
            OwnerState::classify(present, deleted, blocked, paused).hides_cluster_from_members(),
            hides,
            "present={present} deleted={} blocked={} paused={paused}",
            deleted.is_some(),
            blocked.is_some()
        );
    }
}

#[test]
fn the_sql_form_of_the_rule_names_the_same_mark_and_takes_the_admin_exemption() {
    let sql = owner_standing::cluster_visible_to_members_sql!("$7");
    assert!(sql.starts_with("($7::BOOLEAN OR NOT EXISTS ("), "{sql}");
    assert!(
        sql.contains("od.id = c.owner_id AND od.deleted_at IS NOT NULL"),
        "{sql}"
    );
    assert!(
        !sql.contains("blocked_at") && !sql.contains("platform_paused"),
        "{sql}"
    );
}

// ---------------------------------------------------------------------------
// plain tier: the in-memory path
// ---------------------------------------------------------------------------

fn caller(user_id: Uuid, is_admin: bool) -> AuthContext {
    AuthContext { user_id, is_admin }
}

fn user(id: Uuid, deleted: bool, blocked: bool) -> User {
    User {
        id,
        email: format!("{id}@owner.test"),
        password: "x".into(),
        name: "u".into(),
        is_admin: false,
        created_at: datetime::now(),
        license_level: "Free".into(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".into(),
        blocked_at: blocked.then(datetime::now),
        deleted_at: deleted.then(datetime::now),
    }
}

const OWNER_RANK: u8 = 1;

#[tokio::test]
async fn in_memory_a_deleted_owners_cluster_has_no_role_for_a_member_and_a_platform_admin_keeps_it()
{
    let app = TestApp::in_memory().await;
    let state = app.state.clone();
    assert!(state.business_db.is_none());
    let (owner, cluster, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (admin, manager, viewer, outsider, platform) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    {
        let mut store = state.store.write().await;
        store.users.insert(owner, user(owner, false, false));
        store
            .clusters
            .insert(cluster, in_memory_cluster(cluster, owner));
        store
            .servers
            .insert(server, in_memory_server(server, cluster));
        store.cluster_members.insert(
            cluster,
            HashMap::from([
                (admin, "Admin".to_string()),
                (manager, "Manager".to_string()),
                (viewer, "Viewer".to_string()),
            ]),
        );
    }
    // (who, rank while the owner is fine, rank while the owner is deleted)
    let table: [(&str, AuthContext, Option<u8>, Option<u8>); 6] = [
        ("Admin member", caller(admin, false), Some(2), None),
        ("Manager member", caller(manager, false), Some(3), None),
        ("Viewer member", caller(viewer, false), Some(4), None),
        ("outsider", caller(outsider, false), None, None),
        (
            "platform admin",
            caller(platform, true),
            Some(OWNER_RANK),
            Some(OWNER_RANK),
        ),
        // the owner cannot sign in once deleted, but the resolver does not rely on that
        (
            "the deleted owner itself",
            caller(owner, false),
            Some(OWNER_RANK),
            None,
        ),
    ];
    // owner standing: (deleted, blocked) -> use the "fine" column or the "deleted" column
    for (label, deleted, blocked) in [
        ("active", false, false),
        ("blocked", false, true),
        ("deleted", true, false),
        ("deleted and blocked", true, true),
        ("restored", false, false),
    ] {
        {
            let mut store = state.store.write().await;
            store.users.insert(owner, user(owner, deleted, blocked));
        }
        let store = state.store.read().await;
        let cluster_row = store.clusters.get(&cluster).expect("cluster").clone();
        for (who, auth, fine, hidden) in &table {
            let want = if deleted { *hidden } else { *fine };
            assert_eq!(
                get_caller_cluster_role_mem(&store, cluster, auth),
                want,
                "{who}, owner {label}: role"
            );
            assert_eq!(
                has_cluster_access(&store, &cluster_row, auth),
                want.is_some(),
                "{who}, owner {label}: access"
            );
            assert_eq!(
                has_cluster_membership_with(&state, cluster, auth, LookupFailure::Deny)
                    .await
                    .expect("deny never fails"),
                want.is_some() && !auth.is_admin,
                "{who}, owner {label}: membership"
            );
            assert_eq!(
                verify_server_access(&state, server, auth).await.is_ok(),
                want.is_some(),
                "{who}, owner {label}: server access"
            );
        }
    }
    // a deleted owner's outsider-and-member answers are THE SAME error (no oracle)
    {
        let mut store = state.store.write().await;
        store.users.insert(owner, user(owner, true, false));
    }
    let answer =
        |r: Result<Uuid, ApiError>| r.map(|_| ()).map_err(|e| (e.status, e.code, e.message));
    let as_member = answer(verify_server_access(&state, server, &caller(viewer, false)).await);
    let as_stranger = answer(verify_server_access(&state, server, &caller(outsider, false)).await);
    assert_eq!(as_member, as_stranger);
    assert!(as_member.is_err());
}

// ---------------------------------------------------------------------------
// plain tier: the source guard
// ---------------------------------------------------------------------------

/// The tokens that show a function asks the owner's standing (the one rule, in its three forms).
const STANDING_TOKENS: [&str; 4] = [
    "hides_cluster_from_members",
    "cluster_hidden_from_caller",
    "cluster_owner_hidden_in_store",
    "cluster_visible_to_members_sql!",
];

/// Every function of `main.rs` that READS who belongs to a cluster (the member rows, the legacy
/// grants, the in-memory member map) and so can decide a caller's access, with what it is. The
/// first group DECIDES access and must ask the owner's standing; the second group only manages or
/// loads the member list (what the caller may see of it was decided by a function of the first
/// group first, or is not a caller's access at all).
const DECIDERS: &[&str] = &[
    "get_caller_cluster_role_db",
    "get_caller_cluster_role_mem",
    "has_cluster_access_db",
    "has_cluster_access",
    "get_member_role_db",
    "has_cluster_membership_with",
    "list_clusters",
    "get_cluster",
    "update_cluster",
    "get_cluster_my_role",
    "get_prometheus_user_metrics",
];
const NOT_DECIDERS: &[(&str, &str)] = &[
    (
        "list_cluster_members",
        "lists after has_cluster_access_db answered",
    ),
    (
        "add_cluster_member",
        "writes after get_caller_cluster_role_db answered",
    ),
    (
        "update_member_role",
        "writes after get_caller_cluster_role_db answered",
    ),
    (
        "remove_cluster_member",
        "writes after get_caller_cluster_role_db answered",
    ),
    (
        "delete_cluster",
        "owner only; removes the member map with the cluster",
    ),
    (
        "remap_app_user_id",
        "identity remap at sign-in, not a request's access",
    ),
    (
        "hydrate_store_from_business_db",
        "start-up load of the in-memory store",
    ),
    (
        "ensure_oidc_user_for_access_token",
        "sign-in sync of accepted invitations",
    ),
    (
        "check_alert_rule_references_in_memory",
        "is the TARGET of a rule a member, not the caller",
    ),
];

/// The functions of `source`: `(name, code)` with the comment lines removed. A function starts at
/// column 0 with `fn`, `async fn`, `pub(crate) fn` or `pub(crate) async fn`.
fn functions(source: &str) -> Vec<(String, String)> {
    let source = source.replace("\r\n", "\n");
    let mut out: Vec<(String, String)> = Vec::new();
    for line in source.lines() {
        let head = line
            .strip_prefix("pub(crate) ")
            .unwrap_or(line)
            .strip_prefix("async ")
            .unwrap_or_else(|| line.strip_prefix("pub(crate) ").unwrap_or(line));
        if let Some(rest) = head.strip_prefix("fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            out.push((name, String::new()));
            continue;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        if let Some((_, code)) = out.last_mut() {
            code.push_str(line);
            code.push('\n');
        }
    }
    out
}

fn reads_membership(code: &str) -> bool {
    code.contains("FROM cluster_members")
        || code.contains("JOIN cluster_members")
        || code.contains("cluster_access_grants")
        || code.contains(".cluster_members")
}

/// The test-support modules (they INSERT clusters, members and grants as fixtures; no request or
/// dispatch goes through them). Every other non-test module of `src/` is a production module and
/// is scanned.
const TEST_SUPPORT: &[&str] = &["characterization.rs", "cluster_fixture.rs", "oidc_stub.rs"];

/// The production modules of the crate as `(file name relative to src/, source)`: every `.rs`
/// under `src/` (subdirectories included) except `*_tests.rs`, the `*_tests` and `tests`
/// directories and [`TEST_SUPPORT`]. Read at run time, so a NEW module is scanned too.
fn production_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, base: &std::path::Path, out: &mut Vec<(String, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read src")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                if name.ends_with("_tests") || name == "tests" {
                    continue;
                }
                walk(&path, base, out);
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if TEST_SUPPORT.contains(&rel.as_str()) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                out.push((rel, text));
            }
        }
    }
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&base, &base, &mut out);
    out
}

/// Whether `code` calls the function or macro `name`: the name at an identifier boundary,
/// followed by `(` (or, for a macro, by `!` as part of the name itself). A longer name that merely
/// starts with it (`verify_server_access_with` for `verify_server_access`) does not count.
fn calls(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + name.len()..].chars().next();
        let boundary = !before.is_some_and(|c| c.is_alphanumeric() || c == '_');
        boundary && (name.ends_with('!') || after == Some('('))
    })
}

/// The names of the functions of the whole production tree that ASK the owner's standing: they
/// hold one of [`STANDING_TOKENS`], or call one that does (the wrappers). Fixpoint over `all`.
fn asking_functions(all: &[(String, String)]) -> std::collections::HashSet<String> {
    let mut asking: std::collections::HashSet<String> = all
        .iter()
        .filter(|(_, code)| STANDING_TOKENS.iter().any(|t| code.contains(t)))
        .map(|(n, _)| n.clone())
        .collect();
    loop {
        let before = asking.len();
        for (name, code) in all {
            if !asking.contains(name) && asking.iter().any(|a| calls(code, a)) {
                asking.insert(name.clone());
            }
        }
        if asking.len() == before {
            return asking;
        }
    }
}

/// The deciders outside `main.rs`: `(file, function)`. Functions of those files that read
/// membership, grants or compare `owner_id` in SQL must be here and must ask the standing.
const OTHER_DECIDERS: &[(&str, &str)] = &[("alert_eval.rs", "target_may_be_notified")];

/// A function of a module other than `main.rs` that decides who belongs to a cluster: it reads
/// membership or grants, or compares the cluster's `owner_id` in SQL.
fn reads_cluster_access_outside_main(code: &str) -> bool {
    reads_membership(code) || code.contains("owner_id = $")
}

#[test]
fn cluster_access_is_decided_only_by_the_central_helpers() {
    let all = functions(MAIN_SOURCE);
    let mut unknown = Vec::new();
    for (name, code) in &all {
        if !reads_membership(code) {
            continue;
        }
        let known_decider = DECIDERS.contains(&name.as_str());
        let known_other = NOT_DECIDERS.iter().any(|(n, _)| n == name);
        if !known_decider && !known_other {
            unknown.push(name.clone());
        }
        if known_decider {
            assert!(
                STANDING_TOKENS.iter().any(|t| code.contains(t)),
                "`{name}` decides a caller's cluster access but does not ask the owner's standing \
                 (VEZHA-81): use `cluster_hidden_from_caller`, `cluster_owner_hidden_in_store` or \
                 `cluster_visible_to_members_sql!`"
            );
        }
    }
    assert!(
        unknown.is_empty(),
        "these functions read cluster membership and are on neither list of \
         `cluster_owner_deleted_tests` (a new per-route copy of the access decision?): {unknown:?}"
    );
    // the lists name real functions (a rename must move them)
    for name in DECIDERS.iter().chain(NOT_DECIDERS.iter().map(|(n, _)| n)) {
        assert!(
            all.iter()
                .any(|(n, code)| n == name && reads_membership(code)),
            "`{name}` is on a list but is not a function of main.rs that reads membership any more"
        );
    }
}

/// The same guard for every OTHER production module (VEZHA-81 batch 3: the notification dispatch
/// in `alert_eval.rs` decided who may be told about a cluster from `owner_id`, `cluster_members`
/// and the grants with no owner-standing check, and the guard did not look there).
#[test]
fn cluster_access_is_decided_only_by_the_central_helpers_in_every_other_module() {
    let sources = production_sources();
    assert!(
        sources.iter().any(|(f, _)| f == "alert_eval.rs")
            && sources.iter().any(|(f, _)| f == "main.rs"),
        "the scan sees the production modules: {:?}",
        sources.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>()
    );
    let mut everything: Vec<(String, String)> = Vec::new();
    for (_, source) in &sources {
        everything.extend(functions(source));
    }
    let asking = asking_functions(&everything);
    let mut unknown = Vec::new();
    for (file, source) in sources.iter().filter(|(f, _)| f != "main.rs") {
        for (name, code) in functions(source) {
            if !reads_cluster_access_outside_main(&code) {
                continue;
            }
            if OTHER_DECIDERS.contains(&(file.as_str(), name.as_str())) {
                assert!(
                    asking.contains(&name),
                    "`{file}::{name}` decides who belongs to a cluster but does not ask the owner's \
                     standing (VEZHA-81), directly or through a wrapper"
                );
            } else {
                unknown.push(format!("{file}::{name}"));
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "these functions of modules other than main.rs read cluster membership, grants or the \
         owner id and are not on OTHER_DECIDERS (a per-module copy of the access decision?): {unknown:?}"
    );
    for (file, name) in OTHER_DECIDERS {
        let source = &sources
            .iter()
            .find(|(f, _)| f == file)
            .unwrap_or_else(|| panic!("{file} is gone"))
            .1;
        assert!(
            functions(source)
                .iter()
                .any(|(n, code)| n == name && reads_cluster_access_outside_main(code)),
            "`{file}::{name}` is on OTHER_DECIDERS but no longer reads cluster access"
        );
    }
    // the wrapper the dispatch uses asks the central function itself, not a copy of the rule
    let wrapper = everything
        .iter()
        .find(|(n, _)| n == "recipient_sees_cluster")
        .expect("recipient_sees_cluster");
    assert!(
        wrapper.1.contains("cluster_hidden_from_caller"),
        "the dispatch's rule is the central `cluster_hidden_from_caller`"
    );
    // and the dispatch applies it to a recipient that is the creator too (no explicit target)
    let dispatch = everything
        .iter()
        .find(|(n, _)| n == "send_notification_requests")
        .expect("send_notification_requests");
    assert!(
        dispatch
            .1
            .contains("recipient_sees_cluster(db, to.cluster, to.creator)")
            && dispatch
                .1
                .contains("target_may_be_notified(db, to.cluster, target)"),
        "the dispatch filters both the explicit target and the creator"
    );
}

/// The rule exists once: the Rust form returns `Deleted` and nothing else, the SQL form is a
/// macro of the same module, and no production module has a `deleted_at` test of its own on a
/// cluster owner (`od.deleted_at` is the macro's alias and appears nowhere else).
#[test]
fn the_rule_is_defined_once_in_owner_standing() {
    let standing = include_str!("owner_standing.rs");
    assert_eq!(
        standing.matches("fn hides_cluster_from_members(").count(),
        1
    );
    assert!(
        standing.contains("self == OwnerState::Deleted"),
        "the rule is `Deleted` and nothing else"
    );
    for (file, source) in production_sources() {
        if file == "owner_standing.rs" {
            continue;
        }
        assert_eq!(
            source.matches("od.deleted_at").count(),
            0,
            "the SQL form lives in owner_standing, not in `{file}`"
        );
    }
}

/// The exact functions (and the macro) through which a handler reaches the owner-standing rule.
/// Each is checked below to ASK the standing itself, directly or through a wrapper, so a name on
/// this list cannot be a function that never looks at the owner. Matched as a CALL at an
/// identifier boundary (`calls`), not as a substring: a comment or a longer name does not count.
const RESOLVER_NAMES: &[&str] = &[
    "require_may_modify_cluster_object_db",
    "caller_sees_full_command_lines",
    "get_caller_cluster_role_db",
    "get_caller_cluster_role_mem",
    "has_cluster_access_db",
    "has_cluster_access",
    "get_member_role_db",
    "has_cluster_membership_with",
    "verify_server_access",
    "verify_server_access_with",
    "verify_server_role",
    "verify_server_role_with",
    "verify_server_admin_access",
    "verify_server_manager_access",
    "verify_server_container_logs_access",
    "verify_server_forensics_write_access",
    "verify_server_forensics_read_access",
    "verify_server_integrity_admin_access",
    "require_server_cluster_admin_db",
    "cluster_visible_to_members_sql!",
];

/// Routes that are not about one cluster's data (no cluster id in the path): the prefix, and why
/// it is outside the guard.
const ROUTES_OUTSIDE_THE_GUARD: &[(&str, &str)] = &[
    ("/healthz", "no cluster"),
    ("/api/health", "no cluster"),
    ("/api/downloads/", "agent binaries"),
    ("/metrics", "the backend's own metrics"),
    ("/api/auth/", "sign-in"),
    ("/api/notifications/", "the caller's own channels"),
    ("/api/platform-admin/", "platform admin only"),
    ("/swagger", "documentation"),
    (
        "/api/clusters =>",
        "the collection: create is the caller's own, list is `list_clusters` (a decider, SQL macro)",
    ),
    (
        "/api/alert-rules =>",
        "OUT, an owner decision (VEZHA-81 debt): the caller's OWN rules across clusters, no membership check at all, so a member's own rules of a deleted owner's cluster still list; filtering would also change the answer for members who left a cluster",
    ),
];

/// Every route that names a cluster, a server of one or a cluster's metrics reaches a helper of
/// the resolver (directly, or through the named delegate), so no route decides access on its own:
/// the `/api/clusters/{cluster_id}...` families and `/api/prometheus/...`. Any other route of the
/// inventory must be on [`ROUTES_OUTSIDE_THE_GUARD`] with its reason.
#[test]
fn every_cluster_route_handler_reaches_the_central_resolver() {
    // handlers that reach the resolver through a helper
    const DELEGATES: &[(&str, &str)] = &[
        ("get_cluster", "cluster_visible_to_members_sql!"),
        ("update_cluster", "cluster_hidden_from_caller"),
        ("get_cluster_my_role", "cluster_hidden_from_caller"),
        (
            "get_prometheus_user_metrics",
            "cluster_visible_to_members_sql!",
        ),
    ];
    let all = functions(MAIN_SOURCE);
    // every listed name ASKS the standing (a name cannot be listed because it sounds right)
    let asking = asking_functions(&all);
    for name in RESOLVER_NAMES {
        let bare = name.trim_end_matches('!');
        assert!(
            asking.contains(bare) || STANDING_TOKENS.contains(name),
            "`{name}` is on RESOLVER_NAMES but does not ask the owner's standing"
        );
    }
    let mut missing = Vec::new();
    let mut checked = 0;
    for line in ROUTE_INVENTORY.lines() {
        let Some(rest) = line.strip_prefix("route ") else {
            continue;
        };
        if let Some((_, why)) = ROUTES_OUTSIDE_THE_GUARD
            .iter()
            .find(|(prefix, _)| rest.starts_with(prefix))
        {
            assert!(!why.is_empty());
            continue;
        }
        if !(rest.starts_with("/api/clusters/{cluster_id}") || rest.starts_with("/api/prometheus/"))
        {
            missing.push(format!("{rest} (a route on no list of the guard)"));
            continue;
        }
        let Some((_, handlers)) = rest.split_once("=>") else {
            continue;
        };
        for method in handlers.trim().split(',') {
            let Some((_, handler)) = method.split_once(':') else {
                continue;
            };
            let Some((_, code)) = all.iter().find(|(n, _)| n == handler) else {
                missing.push(format!("{handler} (not in main.rs)"));
                continue;
            };
            checked += 1;
            let direct = RESOLVER_NAMES.iter().any(|t| calls(code, t));
            let delegated = DELEGATES
                .iter()
                .any(|(n, t)| *n == handler && code.contains(t));
            let by_cluster_delete = handler == "delete_cluster"; // owner only
            if !(direct || delegated || by_cluster_delete) {
                missing.push(handler.to_string());
            }
        }
    }
    assert!(checked > 60, "the inventory was read ({checked} handlers)");
    assert!(
        missing.is_empty(),
        "cluster route handlers that do not reach the central resolver: {missing:?}"
    );
}

#[test]
fn the_guards_call_matcher_is_exact() {
    assert!(calls(
        "x = verify_server_access(&s)",
        "verify_server_access"
    ));
    assert!(!calls(
        "verify_server_access_with(&s)",
        "verify_server_access"
    ));
    assert!(!calls("my_has_cluster_access(&s)", "has_cluster_access"));
    assert!(!calls(
        "// has_cluster_access is mentioned",
        "has_cluster_access"
    ));
    assert!(calls(
        "concat!(cluster_visible_to_members_sql!(\"$1\"))",
        "cluster_visible_to_members_sql!"
    ));
}

// ---------------------------------------------------------------------------
// database tier
// ---------------------------------------------------------------------------

struct World {
    client: tokio_postgres::Client,
    _app: TestApp,
    state: Arc<AppState>,
    owner: Uuid,
    cluster: Uuid,
    server: Uuid,
    /// (label, caller, rank while the owner is fine)
    callers: Vec<(&'static str, AuthContext, Option<u8>)>,
}

async fn world(with_grants_table: bool) -> World {
    let db = TestDb::create().await.expect("a test database");
    let client = connect_postgres(db.url(), "cluster-owner-deleted")
        .await
        .expect("connect to the test database");
    let mut ids = Vec::new();
    for _ in 0..7 {
        ids.push(Uuid::new_v4());
    }
    let [
        owner,
        admin,
        manager,
        viewer,
        grant_only,
        outsider,
        platform,
    ] = <[Uuid; 7]>::try_from(ids).unwrap();
    for id in [
        owner, admin, manager, viewer, grant_only, outsider, platform,
    ] {
        client
            .batch_execute(&format!(
                "INSERT INTO app_users (id, email, password, name, is_admin) \
                 VALUES ('{id}', '{id}@owner-deleted.test', 'x', 'u', false)"
            ))
            .await
            .unwrap();
    }
    let (cluster, server) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .batch_execute(&format!(
            "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) \
             VALUES ('{cluster}', '{owner}', 'c', 300); \
             INSERT INTO servers (id, cluster_id, name) VALUES ('{server}', '{cluster}', 's'); \
             INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
               ('{cluster}', '{admin}', 'Admin'), ('{cluster}', '{manager}', 'Manager'), \
               ('{cluster}', '{viewer}', 'Viewer')"
        ))
        .await
        .unwrap();
    let mut callers = vec![
        ("Admin member", caller(admin, false), Some(2)),
        ("Manager member", caller(manager, false), Some(3)),
        ("Viewer member", caller(viewer, false), Some(4)),
        ("outsider", caller(outsider, false), None),
        ("platform admin", caller(platform, true), Some(OWNER_RANK)),
        ("the owner itself", caller(owner, false), Some(OWNER_RANK)),
    ];
    if with_grants_table {
        client
            .batch_execute(&format!(
                "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
                 INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{grant_only}')"
            ))
            .await
            .unwrap();
        callers.push(("grant holder", caller(grant_only, false), Some(OWNER_RANK)));
    }
    let app = TestApp::with_database(db).await;
    assert!(app.state.business_db.is_some());
    World {
        client,
        state: app.state.clone(),
        _app: app,
        owner,
        cluster,
        server,
        callers,
    }
}

async fn counts(world: &World) -> String {
    world
        .client
        .query_one(
            "SELECT (SELECT count(*) FROM clusters)::text || '/' || (SELECT count(*) FROM servers) \
             || '/' || (SELECT count(*) FROM cluster_members) || '/' || (SELECT count(*) FROM app_users)",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

async fn set_owner_marks(world: &World, deleted: bool, blocked: bool) {
    world
        .client
        .batch_execute(&format!(
            "UPDATE app_users SET deleted_at = {}, blocked_at = {} WHERE id = '{}'",
            if deleted { "NOW()" } else { "NULL" },
            if blocked { "NOW()" } else { "NULL" },
            world.owner
        ))
        .await
        .unwrap();
}

async fn assert_every_helper(world: &World, deleted: bool, label: &str) {
    let pool = world.state.business_db.as_ref().unwrap();
    let guard = pool.get().await.unwrap();
    let db: &tokio_postgres::Client = &guard;
    for (who, auth, fine) in &world.callers {
        let want = if deleted && !auth.is_admin {
            None
        } else {
            *fine
        };
        let at = format!("{who}, owner {label}");
        assert_eq!(
            get_caller_cluster_role_db(db, world.cluster, auth)
                .await
                .unwrap(),
            want,
            "{at}: get_caller_cluster_role_db"
        );
        assert_eq!(
            has_cluster_access_db(db, world.cluster, world.owner, auth)
                .await
                .unwrap(),
            want.is_some(),
            "{at}: has_cluster_access_db"
        );
        // the member-role read: a grant holder has no member row (None before and after), the
        // owner and a platform admin read as Admin
        let role = get_member_role_db(db, world.cluster, world.owner, auth)
            .await
            .unwrap();
        let want_role = match (*who, want) {
            (_, None) | ("grant holder", _) => None,
            ("Admin member", _) => Some("Admin"),
            ("Manager member", _) => Some("Manager"),
            ("Viewer member", _) => Some("Viewer"),
            _ => Some("Admin"),
        };
        assert_eq!(role.as_deref(), want_role, "{at}: get_member_role_db");
        for mode in [LookupFailure::Deny, LookupFailure::Surface] {
            assert_eq!(
                has_cluster_membership_with(&world.state, world.cluster, auth, mode)
                    .await
                    .unwrap(),
                want.is_some() && !auth.is_admin,
                "{at}: has_cluster_membership_with {mode:?} (a platform admin is let in earlier, by verify_server_access)"
            );
        }
        assert_eq!(
            verify_server_access(&world.state, world.server, auth)
                .await
                .is_ok(),
            want.is_some(),
            "{at}: verify_server_access"
        );
        assert_eq!(
            verify_server_admin_access(&world.state, world.server, auth)
                .await
                .is_ok(),
            want.is_some_and(|rank| rank <= 2),
            "{at}: verify_server_admin_access"
        );
    }
    // the SQL form agrees with the Rust form: the cluster is listed for the exemption flag
    // or while the owner is not deleted
    for admin_flag in [false, true] {
        let listed = db
            .query(
                concat!(
                    "SELECT c.id FROM clusters c WHERE ",
                    owner_standing::cluster_visible_to_members_sql!("$1")
                ),
                &[&admin_flag],
            )
            .await
            .unwrap()
            .len();
        assert_eq!(
            listed,
            usize::from(admin_flag || !deleted),
            "owner {label}, admin flag {admin_flag}: the SQL form"
        );
    }
}

async fn run_world(with_grants_table: bool) {
    let world = world(with_grants_table).await;
    let rows = counts(&world).await;
    // a deleted grant holder is not part of `callers` when the table is absent: the grant is not
    // a way in on an older schema either way
    for (label, deleted, blocked) in [
        ("active", false, false),
        ("blocked", false, true),
        ("deleted", true, false),
        ("deleted and blocked", true, true),
        ("restored", false, false),
        ("deleted again", true, false),
        ("restored again", false, false),
    ] {
        set_owner_marks(&world, deleted, blocked).await;
        assert_every_helper(&world, deleted, label).await;
    }
    assert_eq!(counts(&world).await, rows, "no row was added or removed");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_the_database_every_resolver_helper_refuses_members_of_a_deleted_owners_cluster() {
    run_world(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn on_the_database_without_the_grants_table_the_same_holds() {
    run_world(false).await;
}
