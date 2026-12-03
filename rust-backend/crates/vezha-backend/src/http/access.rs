// VEZHA-37: verify_server_access, ownership and role gates (slice H10).

use crate::*;
use vezha_domain::access::cluster_role_rank;

/// The membership gate of every server route, the upgrade of the tunnels and the session watchdog's tick: the server's cluster, and the
/// caller's membership of it. A read that FAILS is the failure of the request, never a verdict about the caller (VEZHA-35 PG2c-1b, PG2c-1
/// QA F-1; [`has_cluster_membership`]): the request gates used to read a failure as "no access" (VEZHA-139) and told a member of the
/// cluster so when the pool was busy; the watchdog tells a failed read (keep the session) from a refusal (end it) by the status.
pub(crate) async fn verify_server_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    if auth.is_admin {
        return get_server_cluster_id(state, server_id).await;
    }
    let cluster_id = get_server_cluster_id(state, server_id).await?;
    let has_access = has_cluster_membership(state, cluster_id, auth).await?;
    if !has_access {
        return Err(ApiError::forbidden(
            ERR_NO_ACCESS_TO_SERVER,
            "No access to this server",
        ));
    }
    Ok(cluster_id)
}

/// The code of the membership refusal of every server route ("No access to this server").
pub(crate) const ERR_NO_ACCESS_TO_SERVER: u64 = 0x00030022;

/// The one place that turns a minimum cluster role into a 403 for a server route:
/// membership first (an outsider gets the "No access to this server" answer of every
/// server route, an unknown server a 404), then the caller's effective rank against
/// `max_rank` (lower = more privileged, see `cluster_role_rank`) through
/// `server_role_allows` (platform admins pass, grant holders count as Owner), and
/// `code` / `text` are the denial of the route family. Returns the server's cluster id.
/// The `verify_server_*_access` gates below are one call each, so the ladder exists
/// once and the gates differ only by their rank, code and text.
pub(crate) async fn verify_server_role(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    max_rank: u8,
    code: u64,
    text: &str,
) -> Result<Uuid, ApiError> {
    let required = role_label(Some(max_rank));
    let (cluster_id, rank) = match server_role_rank(state, server_id, auth).await {
        Ok(found) => found,
        // an outsider: the membership answer of every server route, with the same line as a
        // role refusal (VEZHA-226): it is a probe of a gated route all the same
        Err(error) if error.code == ERR_NO_ACCESS_TO_SERVER => {
            return Err(refuse_role(
                auth,
                GateResource::Server(server_id),
                required,
                role_label(None),
                error.code,
                error.message,
            ));
        }
        Err(error) => return Err(error),
    };
    if rank <= max_rank {
        Ok(cluster_id)
    } else {
        Err(refuse_role(
            auth,
            GateResource::Server(server_id),
            required,
            role_label(Some(rank)),
            code,
            text,
        ))
    }
}

/// Stricter version of `verify_server_access` for "remote control"
/// endpoints — terminal, VNC, docker-exec — where the user can drive
/// arbitrary commands on the host. Requires the caller's effective
/// cluster role to be Owner or Admin (rank ≤ 2). Viewer and Manager
/// can still see metrics and audit logs but cannot start an
/// interactive session.
///
/// Platform admins always pass. Owners always pass. Grant-holders
/// pass because TASK-039-J makes their effective rank `Owner`.
/// `cluster_members` rows with `Manager` or `Viewer` role get 403.
///
/// The upgrade of the three tunnels calls it, and the session watchdog asks it again every tick (VEZHA-139): one ladder, one code and
/// one text. A read that fails is the failure of the request in both (PG2c-1b), which the watchdog reads as "ask again at the next tick".
pub(crate) async fn verify_server_admin_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B0009,
        "Admin or Owner role required for remote-control sessions",
    )
    .await
}

/// Role gate for reading the logs of a docker container (VEZHA-141). Container
/// logs commonly carry credentials and personal data, and the terminal, VNC and
/// docker exec routes already need Admin to reach the same data, so the read is
/// held to the same level: Owner or Admin (rank <= 2). Same ladder
/// (`server_role_allows`), platform-admin and grant-holder rules and
/// membership-first order as `verify_server_admin_access`, with its own code and
/// text because that message is about remote-control sessions.
///
/// Call it right after `require_user`, before the container id is used and before
/// anything is sent to the agent.
pub(crate) async fn verify_server_container_logs_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B000C,
        "Admin or Owner role required to read container logs on a server",
    )
    .await
}

/// Role gate for the routes that change a host without opening an
/// interactive session: start / stop / restart a service or a docker
/// container and prune docker images (VEZHA-137). Requires the caller's
/// effective cluster role to be Owner, Admin or Manager (rank <= 3), so the
/// read-only Viewer role cannot take a service down. Same ladder, same
/// platform-admin and grant-holder rules and same 403 shape as
/// `verify_server_admin_access`; membership is checked first, so an outsider
/// still gets the "No access to this server" answer of every server route.
///
/// Call it before anything is sent to the agent.
pub(crate) async fn verify_server_manager_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000A,
        "Manager, Admin or Owner role required to control services and docker on a server",
    )
    .await
}

/// Role gate for the WRITE routes of the directory-integrity and web-forensic
/// features (VEZHA-104): create a watch, run a snapshot now, start / delete a
/// diff, start / delete a forensic report (a log scan of up to 30 days). The
/// agent executes every one of them on the host, so the read-only Viewer role
/// is refused. Update / delete of a watch and the baseline reset, which can
/// blind the monitoring, need `verify_server_integrity_admin_access`
/// (VEZHA-211). Same ladder, platform-admin and grant-holder rules and
/// membership-first order as
/// `verify_server_manager_access` (Owner, Admin or Manager pass), with its own
/// code and text because that message is about services and docker.
///
/// Call it right after `require_user`, before the licence check and before
/// anything is sent to the agent. The read routes of the same features (list,
/// get, status, chunk) are held to the same level by
/// `verify_server_forensics_read_access` (VEZHA-216).
pub(crate) async fn verify_server_forensics_write_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000B,
        "Manager, Admin or Owner role required to change integrity watches or run forensic scans on a server",
    )
    .await
}

/// Role gate for the three integrity operations that can BLIND file-integrity
/// monitoring (VEZHA-211): update a watch (an update whose excludes are `**` watches
/// nothing, which is a delete), delete a watch (its snapshots and baseline go with it) and
/// reset a baseline (every snapshot taken so far is wiped, so earlier tampering is no
/// longer a difference). Separation of duties: the Manager who creates watches, runs
/// snapshots and starts diffs and scans (`verify_server_forensics_write_access`) cannot
/// also switch the monitoring off. Owner or Admin (rank <= 2) pass; same ladder,
/// platform-admin and grant-holder rules and membership-first order as the other gates,
/// with its own code and text.
///
/// This is a DEFAULT of the product owner, documented in TESTING.md: the Manager level is
/// restored by calling `verify_server_forensics_write_access` instead of this gate in the
/// three handlers (`integrity_watch_update`, `integrity_watch_delete`,
/// `integrity_reset_baseline`).
///
/// Call it right after `require_user`, before the licence check, before the ids are
/// validated and before anything is sent to the agent.
pub(crate) async fn verify_server_integrity_admin_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Admin"),
        0x000B000E,
        "Admin or Owner role required to change or delete integrity watches or reset the baseline",
    )
    .await
}

/// Role gate for the READ routes of the directory-integrity and web-forensic
/// features (VEZHA-216): forensic report status and chunk, integrity watch list
/// and get, snapshot list, diff status and chunk. What the agent answers is
/// the customer's web access-log analysis (client IPs and the URL paths they
/// requested), the watch configuration (watched directories, include and
/// exclude globs), snapshot metadata and file-level diffs (paths, sizes and
/// SHA-256 hashes, never file contents), so a read-only Viewer is refused.
/// Manager is the minimum, not Admin: a Manager may already start a scan and a
/// diff and create watches (`verify_server_forensics_write_access`), and the
/// status and chunk routes are how it reads back what it started. Same ladder,
/// platform-admin and grant-holder rules and membership-first order as the
/// write gate, with its own code and text because that message is about
/// changing watches and running scans.
///
/// Call it right after `require_user`, before the licence check, before the
/// ids are validated and before anything is sent to the agent.
pub(crate) async fn verify_server_forensics_read_access(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    verify_server_role(
        state,
        server_id,
        auth,
        cluster_role_rank("Manager"),
        0x000B000D,
        "Manager, Admin or Owner role required to read integrity watches, snapshots, diffs and forensic reports on a server",
    )
    .await
}

/// Membership check plus the caller's effective rank against `max_rank`
/// (lower = more privileged, see `cluster_role_rank`). Returns the server's
/// cluster id and whether the rank is high enough; a caller without any
/// access to the server's cluster is an error here, like everywhere else.
/// Platform admins always pass. A read that FAILS is the failure of the request, never a refusal
/// ([`has_cluster_membership`]).
pub(crate) async fn server_role_allows(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
    max_rank: u8,
) -> Result<(Uuid, bool), ApiError> {
    let (cluster_id, rank) = server_role_rank(state, server_id, auth).await?;
    Ok((cluster_id, auth.is_admin || rank <= max_rank))
}

/// The membership check and the caller's effective rank behind [`server_role_allows`],
/// for the gates that also need the rank (the refusal log, VEZHA-226): the server's cluster id
/// and the rank (a caller with no role, and an unrecognised role, rank `u8::MAX`; a platform
/// admin ranks as Owner without a lookup).
pub(crate) async fn server_role_rank(
    state: &AppState,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<(Uuid, u8), ApiError> {
    let cluster_id = verify_server_access(state, server_id, auth).await?;
    if auth.is_admin {
        return Ok((cluster_id, cluster_role_rank("Owner")));
    }
    // one bounded lookup of this request, through the access port (VEZHA-35 PG2b: no connection of the in-tree pool is held for it,
    // and none across any external call: VEZHA-33 S1 discipline)
    let rank = rank_of_a_caller_with_no_role_last(
        get_caller_cluster_role_db(state, cluster_id, auth).await?,
    );
    Ok((cluster_id, rank))
}

/// The rank of a caller the role ladder found NO role for: the last one, `u8::MAX`, which no gate's `max_rank` admits (PG2b QA F-5). It
/// is reachable in the race the check and the write of every route have (the membership gate of `verify_server_access` let the
/// caller in, and the member row was removed before the role was read): the caller is then an outsider for the role gate, never an
/// Owner (the plant `unwrap_or(1)` survived 72 tests before this function and its tests existed). The rank that [`cluster_role_rank`]
/// gives an unrecognised role is the same value.
pub(crate) fn rank_of_a_caller_with_no_role_last(role: Option<u8>) -> u8 {
    role.unwrap_or(u8::MAX)
}

pub(crate) async fn get_server_cluster_id(
    state: &AppState,
    server_id: Uuid,
) -> Result<Uuid, ApiError> {
    lookup_server_cluster(state, server_id, None).await
}

/// Whether the `{cluster_id}` of a server sub-resource path names the cluster that OWNS the
/// server (VEZHA-145). The ONE comparison every route of `/api/clusters/{cluster_id}/servers/
/// {server_id}/...` makes, whichever lookup it runs: a path id that is not a UUID is not the
/// owner's either, so it is refused like any other cluster (a malformed id used to be ignored
/// by every route but the terminal).
pub(crate) fn path_cluster_owns_server(path_cluster: &str, server_cluster: Uuid) -> bool {
    path_cluster_owns(path_cluster, server_cluster)
}

/// The comparison itself, for any object that belongs to one cluster (a server, VEZHA-145; an
/// alert rule, rule group, process favourite or incident, VEZHA-121): the `{cluster_id}` of the
/// path names the object's cluster. A path id that is not a UUID is not the cluster's either.
pub(crate) fn path_cluster_owns(path_cluster: &str, object_cluster: Uuid) -> bool {
    Uuid::parse_str(path_cluster).is_ok_and(|path| path == object_cluster)
}

/// VEZHA-121: the ONE rule of every id-addressed route under `/api/clusters/{cluster_id}/...` that
/// is not a server sub-resource (alert rule update / delete, rule group get / update / delete,
/// process favourite delete, incident get / events / metrics; acknowledge binds the incident in
/// its own statement). The object the id names must belong to the path cluster, and a path that
/// is not its cluster answers exactly like an unknown id of the route (`unknown` is the route's
/// own not-found answer: the same status, code and text), for every caller and before membership
/// is looked at, so the answer is no oracle for an object of a cluster the caller is not in.
pub(crate) fn require_object_in_path_cluster(
    path_cluster: &str,
    object_cluster: Uuid,
    unknown: impl FnOnce() -> ApiError,
) -> Result<(), ApiError> {
    if path_cluster_owns(path_cluster, object_cluster) {
        Ok(())
    } else {
        Err(unknown())
    }
}

/// The lowest cluster role that may UPDATE or DELETE an alert rule, an alert rule group or a
/// process favorite THAT ANOTHER USER CREATED (VEZHA-125). ORCHESTRATOR DEFAULT pending the
/// owner's veto (TESTING.md, "Ownership of alert rules, groups and favorites"): the item's
/// creator, a cluster Admin, the cluster Owner (a grant holder ranks as Owner on every gate)
/// and a platform admin may modify it; a Manager or Viewer who is not the creator may not.
/// `"Owner"` drops the Admin (creator, Owner, platform admin: the old group and favorite
/// model); the old per-resource rules come back only by reverting the VEZHA-125 commit
/// (TESTING.md).
pub(crate) const CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE: &str = "Admin";

/// The ONE ownership rule of the update and delete routes of rules, groups and favorites
/// (VEZHA-125), from the caller's cluster rank (`None`: no access to the cluster; an outsider,
/// and a creator who has left the cluster, are refused: VEZHA-121). Fails closed: an unknown
/// role text ranks `u8::MAX`, which is neither an Admin nor, unless the creator, entitled.
pub(crate) fn caller_may_modify_cluster_object(caller_rank: Option<u8>, is_creator: bool) -> bool {
    match caller_rank {
        None => false,
        Some(_) if is_creator => true,
        Some(rank) => rank <= cluster_role_rank(CLUSTER_OBJECT_MODIFY_ANY_MIN_ROLE),
    }
}

/// [`caller_may_modify_cluster_object`] for the database path: `creator_id` is the stored
/// creator of the item, `cluster_id` the cluster it is bound to (the path cluster, once
/// `require_object_in_path_cluster` passed); `denied` is the route's own 403 (the ownership
/// codes are not role refusals: the role-refusal inventory lists them as such).
pub(crate) async fn require_may_modify_cluster_object_db(
    state: &AppState,
    cluster_id: Uuid,
    creator_id: Uuid,
    auth: &AuthContext,
    denied: impl FnOnce() -> ApiError,
) -> Result<(), ApiError> {
    let caller_rank = get_caller_cluster_role_db(state, cluster_id, auth).await?;
    if caller_may_modify_cluster_object(caller_rank, creator_id == auth.user_id) {
        Ok(())
    } else {
        Err(denied())
    }
}

/// A server sub-resource route acts on the cluster that OWNS the server and refuses a path
/// whose cluster is not the server's, answering exactly like an unknown server id (VEZHA-145):
/// the same status, code and text, before membership or role is looked at, so the answer is no
/// oracle for the existence of a server in a cluster the caller is not a member of. Call it
/// right after sign-in (and after the server id is parsed) on every such route that has no
/// lookup of its own; it returns the server's cluster, the one the audit rows go under.
pub(crate) async fn require_server_in_path_cluster(
    state: &AppState,
    path_cluster: &str,
    server_id: Uuid,
) -> Result<Uuid, ApiError> {
    lookup_server_cluster(state, server_id, Some(path_cluster)).await
}

/// The server's cluster id, from the database. With `path_cluster`
/// (VEZHA-145) a path that is not the owner's answers as the unknown server does.
pub(crate) async fn lookup_server_cluster(
    state: &AppState,
    server_id: Uuid,
    path_cluster: Option<&str>,
) -> Result<Uuid, ApiError> {
    // one small bounded lookup of this request, through the access port (VEZHA-35 PG2c-1: no connection of the in-tree pool is held for
    // it, and none across any external call of the handler: VEZHA-33 S1 discipline)
    let Some(cluster_id) = state
        .ports
        .cluster_access
        .server_cluster(server_id)
        .await
        .map_err(server_lookup_failed)?
    else {
        return Err(ApiError::not_found(
            codes::ERR_SERVER_NOT_FOUND,
            "Server not found",
        ));
    };
    if path_cluster.is_some_and(|path| !path_cluster_owns_server(path, cluster_id)) {
        return Err(ApiError::not_found(
            codes::ERR_SERVER_NOT_FOUND,
            "Server not found",
        ));
    }
    Ok(cluster_id)
}

/// The maker of the cluster a route loads before its access check (VEZHA-35 PG2c-2): the one read the routes used to make as `SELECT id,
/// owner_id, name, ... FROM clusters WHERE id = $1` on their own connection of the in-tree pool, through the cluster directory (the
/// directory pool, one checkout) before they take a connection. `None` is a cluster that is not there (the route's own 404); a
/// read that FAILS is the failure of the request ([`repo_read_api_error`]: the pool's 503 for its classes, the 500 `0x00FF0002` with
/// the route's own `message` for any other), never "no such cluster".
pub(crate) async fn cluster_owner_for_route(
    state: &AppState,
    cluster_id: Uuid,
    message: &'static str,
) -> Result<Option<Uuid>, ApiError> {
    state
        .ports
        .clusters
        .owner(cluster_id)
        .await
        .map_err(|err| repo_read_api_error(message, err))
}

/// A failed read of a server's cluster: the pool's 503 (with its `Retry-After`) for the classes the wire table of PG2a names (no
/// connection, a lock, the server out of resources), and for any other failure the fixed 500 this lookup always answered
/// (`0x00030023`, "database error"; the failure itself goes to the log through [`repo_api_error`]).
fn server_lookup_failed(err: vezha_application::RepoError) -> ApiError {
    let api = repo_read_api_error("failed to look up a server's cluster", err);
    if api.status == StatusCode::INTERNAL_SERVER_ERROR {
        ApiError::internal(0x00030023, "database error")
    } else {
        api
    }
}

/// A read of the membership gate that FAILED, as the failure of the request (VEZHA-35 PG2c-1b, PG2c-1 QA F-1). The gate used to carry
/// a choice, `LookupFailure::{Deny, Surface}` (VEZHA-139): the request gates read a failed lookup as "no access" ("fail closed"), the
/// session watchdog gave the failure up. `Deny` was safe against an admission and wrong about a MEMBER: the reads moved to a pool that
/// a crowd can refuse, and a legitimate member of a cluster was told "No access to this server" (403) where the route owed a 503 to
/// retry (a lock on the member rows said the same to every member for as long as it was held). A failed read says nothing about the
/// caller, so it is never an answer about him, to a request gate or to the watchdog: the request fails closed with the status of the
/// failure, and the watchdog (which ends a session on a 403 / 404 only) keeps the session.
///
/// What it gives up is what the other readers of PG2b give up: the pool's own 503 `0x00090001` (with its `Retry-After`) for a connection
/// that could not be had, the server out of resources, a lock that could not be taken (the directory pool's `lock_timeout`) or a unit
/// to run again; the fixed 500 `ERR_MEMBERSHIP_LOOKUP_FAILED` ("database error", the failure in the log at `warn`) for any other failure.
/// An outsider and a member get the same answer to the same failure.
fn membership_read_failed(err: vezha_application::RepoError) -> ApiError {
    if err.is_unavailable()
        || matches!(
            err,
            vezha_application::RepoError::LockNotAvailable
                | vezha_application::RepoError::Retryable
                // a connection cut under a READ is the retryable 503, not the fixed 500 (PG2c-2, PG2c-1b QA F-2)
                | vezha_application::RepoError::ConnectionLost
        )
    {
        return repo_read_api_error("cluster membership lookup failed", err);
    }
    // one line per window with the count held back (PG2c-2, PG2c-1b QA F-5: it was one per failed request)
    if let Some(held_back) = BUSY_LOG_GATE.due(Instant::now()) {
        warn!(error = %err, held_back, "cluster membership lookup failed");
    }
    ApiError::internal(ERR_MEMBERSHIP_LOOKUP_FAILED, "database error")
}

/// Is the caller the owner, a member or a grant holder of the cluster? A read that FAILS is an `Err` (the failure of the request,
/// [`membership_read_failed`]): never `Ok(false)` ("no access") and never `Ok(true)`.
pub(crate) async fn has_cluster_membership(
    state: &AppState,
    cluster_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    // VEZHA-35 PG2c-1: the facts are read through the access port (the directory pool: no connection of the in-tree pool is held for
    // the lookup, and none across any other call). Three of the four statements the helper ran are the port's three methods now:
    // the hidden-owner read and the owner read were two statements of one table, they are ONE `owner` call; the member row and the
    // grant (a `UNION ALL` with an undefined-table fallback to the member row alone) are `member_role` and `holds_grant`, the port
    // answering "no grant" for a deployment without the legacy table, as the fallback did.
    //
    // VEZHA-81: a deleted owner's cluster is the non-member answer (the one read of `get_caller_cluster_role_db`); a failed read is the
    // failure of the request (PG2c-1b). A platform admin is never refused by the rule, and a cluster that is not there is not "hidden"
    // (the member and grant reads then find nothing). One checkout at a time: each port call takes its connection and gives it back
    // before the next (a gate never holds two connections of the directory pool).
    let access = &state.ports.cluster_access;
    match access.owner(cluster_id).await {
        Ok(Some(owner)) => {
            if !auth.is_admin && owner.state.hides_cluster_from_members() {
                return Ok(false);
            }
            if owner.id == auth.user_id {
                return Ok(true);
            }
        }
        Ok(None) => {}
        Err(err) => return Err(membership_read_failed(err)),
    }
    // TASK-039-J — also accept `cluster_access_grants` rows.
    // Per product intent ("if user is added to cluster they can act
    // as owner"), grants are equivalent to full membership for
    // every per-server endpoint (terminal, VNC, integrity,
    // metrics, etc). Mirrors `has_cluster_access_db`.
    match access.member_role(cluster_id, auth.user_id).await {
        Ok(Some(_)) => return Ok(true),
        Ok(None) => {}
        Err(err) => return Err(membership_read_failed(err)),
    }
    // `cluster_access_grants` is optional in the schema (older deployments may not have run the grants migration yet): the port
    // answers `false` for a deployment without it, so a legit member (found above) is never a 500.
    access
        .holds_grant(cluster_id, auth.user_id)
        .await
        .map_err(membership_read_failed)
}

/// VEZHA-35 PG2b: the access helpers below (`has_cluster_access_db`, `get_member_role_db`, `get_caller_cluster_role_db`,
/// `cluster_hidden_from_caller_db`, `require_may_modify_cluster_object_db`) keep their names, their ladders and their texts, and read
/// their FACTS through the cluster access port (`state.ports.cluster_access`: the owner and the standing of the owner's account, the
/// member row, the legacy grant) instead of a statement on the request's connection of the in-tree pool. A failed read is answered by
/// [`repo_api_error`] with the helper's own fixed text: the 500 it always was, and the pool's 503 with `Retry-After` for the classes
/// the wire table of PG2a names (no connection, a lock that could not be taken, a unit to run again, the server out of resources).
fn access_read_failed(
    message: &'static str,
) -> impl FnOnce(vezha_application::RepoError) -> ApiError {
    move |error| repo_read_api_error(message, error)
}

pub(crate) async fn has_cluster_access_db(
    state: &AppState,
    cluster_id: Uuid,
    owner_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    if auth.is_admin {
        return Ok(true);
    }
    // VEZHA-81: a deleted owner's cluster is the non-member answer for everybody but a
    // platform admin (the one read `get_caller_cluster_role_db` also stands on).
    if cluster_hidden_from_caller_db(state, cluster_id, auth).await? {
        return Ok(false);
    }
    if owner_id == auth.user_id {
        return Ok(true);
    }

    let access = &state.ports.cluster_access;
    if access
        .member_role(cluster_id, auth.user_id)
        .await
        .map_err(access_read_failed("failed to check cluster access"))?
        .is_some()
    {
        return Ok(true);
    }
    // the legacy grants table is optional: a deployment without it has no grant holder (the port answers `false`, not an error)
    access
        .holds_grant(cluster_id, auth.user_id)
        .await
        .map_err(access_read_failed(
            "failed to check legacy cluster access grants",
        ))
}

/// Returns the member role for a user in a cluster.
/// Owner gets "Admin". Platform admins get "Admin".
/// Returns None if the user has no access.
pub(crate) async fn get_member_role_db(
    state: &AppState,
    cluster_id: Uuid,
    owner_id: Uuid,
    auth: &AuthContext,
) -> Result<Option<String>, ApiError> {
    if auth.is_admin {
        return Ok(Some("Admin".to_string()));
    }
    // VEZHA-81: as in `has_cluster_access_db`, a deleted owner's cluster has no role for anybody
    // but a platform admin.
    if cluster_hidden_from_caller_db(state, cluster_id, auth).await? {
        return Ok(None);
    }
    if owner_id == auth.user_id {
        return Ok(Some("Admin".to_string()));
    }
    state
        .ports
        .cluster_access
        .member_role(cluster_id, auth.user_id)
        .await
        .map_err(access_read_failed("failed to get member role"))
}

/// Get the caller's cluster role rank for a server's cluster (DB path).
/// Loads cluster_id from the server row, then delegates to role check.
///
/// `path_cluster` is the `{cluster_id}` of a `/api/clusters/{cluster_id}/servers/{server_id}`
/// route (`None` on a route that has none): a path that is not the server's own cluster
/// answers like an unknown server (VEZHA-145), before the caller's role is looked at.
pub(crate) async fn require_server_cluster_admin_db(
    state: &AppState,
    path_cluster: Option<&str>,
    server_id: Uuid,
    auth: &AuthContext,
) -> Result<Uuid, ApiError> {
    // VEZHA-35 PG2c-1: the server's cluster through the access port (it was `servers JOIN clusters` on the caller's connection, which
    // read `owner_id` and never used it; the foreign key gives every server its cluster row). PG2c-2: the connection the callers used
    // to pass (and that this gate never read on) is gone from the signature: a caller takes its own connection AFTER this gate, so no
    // connection of the in-tree pool is held while the gate waits for the directory pool (PG2c-1b QA F-1).
    let cluster_id = state
        .ports
        .cluster_access
        .server_cluster(server_id)
        .await
        .map_err(access_read_failed("failed to load server"))?
        .ok_or_else(|| ApiError::not_found(0x00FF0003, "server not found"))?;
    if path_cluster.is_some_and(|path| !path_cluster_owns_server(path, cluster_id)) {
        return Err(ApiError::not_found(0x00FF0003, "server not found"));
    }
    let caller_rank = get_caller_cluster_role_db(state, cluster_id, auth)
        .await?
        .ok_or_else(|| {
            refuse_role(
                auth,
                GateResource::Server(server_id),
                "Admin",
                role_label(None),
                0x00FF0004,
                "server access denied",
            )
        })?;
    if caller_rank > cluster_role_rank("Admin") {
        return Err(refuse_role(
            auth,
            GateResource::Server(server_id),
            "Admin",
            role_label(Some(caller_rank)),
            0x00FF0005,
            "server access denied",
        ));
    }
    Ok(cluster_id)
}

/// A licence may only be attached to a server whose cluster is owned by the
/// licence's customer (`licenses.customer_id == clusters.owner_id`); being a
/// cluster Admin is not enough (VEZHA-73). The rule fails closed: a licence that
/// is not provably the owner's is answered with 404 "license not found"
/// (0x00080039), whether it belongs to someone else or does not exist, so the
/// denial does not tell the caller which of the two it is, and an unknown id
/// never reaches the statement that closes the current assignment. Platform
/// admins are exempt, as before the check existed; their unknown id is stopped by
/// the one statement of `assign_license_to_server` (`ASSIGN_LICENSE_SQL`: the
/// insert reads the licence's row, no row means the same 404 0x00080039 with
/// nothing written, VEZHA-67).
pub(crate) async fn require_license_of_cluster_owner_db(
    state: &AppState,
    server_id: Uuid,
    license_id: Uuid,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    if auth.is_admin {
        return Ok(());
    }
    // VEZHA-35 PG2c-2: the one comparison (the licence's customer against the maker of the server's cluster) is the access port's
    // `licence_of_server_owner` (the directory pool, one checkout, no connection of the in-tree pool held): `None` is a licence or a
    // server that is not there, which is not "the owner's" and answers the same 404 as someone else's licence; a read that FAILS is
    // the failure of the request (the 503 of the pool's classes, the fixed 500 `0x00FF0002` for any other), never the 404 of a verdict
    // and never an admission.
    let owned = state
        .ports
        .cluster_access
        .licence_of_server_owner(server_id, license_id)
        .await
        .map_err(access_read_failed("failed to check license ownership"))?;
    if owned != Some(true) {
        // A log line, not an audit_log row (VEZHA-226: a row per refusal would let a
        // probing user fill the audit table), through the helper of every role refusal. The
        // license id is a request input, so it is no longer in the line; whether it exists
        // and is foreign is not logged either (the 404 hides it from the caller on purpose).
        log_role_refusal(
            auth,
            GateResource::Server(server_id),
            "rule:license_of_cluster_owner",
            "unknown",
            0x00080039,
        );
        return Err(ApiError::not_found(0x00080039, "license not found"));
    }
    Ok(())
}

/// The lowest cluster role that may mint a server JOIN OTP (`generate_join_otp`) or a
/// server RECONNECT OTP (`generate_reconnect_otp`) (VEZHA-197). A join OTP lets whoever
/// holds it enrol a server into the cluster and a reconnect OTP lets an agent take over
/// a server record and rotate its identity secret, so the read-only Viewer role must not
/// mint either. ONE constant for both routes and both storage paths: a product decision
/// to let Managers do it too is a change of this single line (`"Admin"` -> `"Manager"`;
/// the refusal text follows, and the tests that expect Manager to be refused flip).
/// Platform admins and cluster owners always pass. A grant holder passes only when no
/// `cluster_members` row says otherwise: `get_caller_cluster_role_db` ranks a grant holder as
/// Owner (TASK-039-J) but reads the member row first, so a Viewer who also holds a grant stays
/// a Viewer here, exactly as on every other role gate (`verify_server_role`, the audit log).
pub(crate) const OTP_MINT_MIN_ROLE: &str = "Admin";

/// Whether a caller with this cluster rank (`None`: no role found, which counts as the
/// lowest) may mint a join or reconnect OTP. The one comparison of both routes.
pub(crate) fn caller_may_mint_otp(caller_rank: Option<u8>) -> bool {
    rank_of_a_caller_with_no_role_last(caller_rank) <= cluster_role_rank(OTP_MINT_MIN_ROLE)
}

/// The 403 of a caller whose role is below [`OTP_MINT_MIN_ROLE`]. `code` is the route's
/// own code for its storage path; the text names the role, not anything the caller sent.
/// The refusal is logged by [`refuse_role`] (VEZHA-226).
pub(crate) fn otp_role_denied(
    auth: &AuthContext,
    resource: GateResource,
    caller_rank: Option<u8>,
    code: u64,
    what: &str,
) -> ApiError {
    refuse_role(
        auth,
        resource,
        OTP_MINT_MIN_ROLE,
        role_label(caller_rank),
        code,
        format!("{OTP_MINT_MIN_ROLE} role or higher required to {what}"),
    )
}

/// The lowest cluster role that may CREATE an alert rule, an alert rule group or a process
/// favorite (`create_alert_rule`, `create_alert_rule_group`, `create_process_favorite`;
/// VEZHA-105). A cluster Viewer is read-only: it reads rules, groups and favorites and creates
/// none. ORCHESTRATOR DEFAULT pending the owner's veto (TESTING.md, "Viewer is read-only for
/// alert rules, groups and favorites"): the owner answered "no preference". Reverting it is a
/// change of this single line (`"Manager"` -> `"Viewer"`, the lowest rank, which every member
/// passes; the refusal then never fires for a member, and the tests that expect a Viewer to be
/// refused flip). Platform admins, cluster owners and access-grant holders always pass (their
/// rank is Owner, as on every other gate). Update and delete are NOT gated here: ownership
/// decides them (VEZHA-121, VEZHA-125).
pub(crate) const CLUSTER_OBJECT_CREATE_MIN_ROLE: &str = "Manager";

/// Whether a caller with this cluster rank (`None`: no role found, which counts as the lowest
/// and is an outsider) may create a rule, a group or a favorite. The one comparison of the
/// three routes.
pub(crate) fn caller_may_create_cluster_objects(caller_rank: Option<u8>) -> bool {
    rank_of_a_caller_with_no_role_last(caller_rank)
        <= cluster_role_rank(CLUSTER_OBJECT_CREATE_MIN_ROLE)
}

/// The resource a role gate guards (VEZHA-226): the id is the one the gate already holds
/// (the cluster, or the server of the route), never anything else the request carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateResource {
    Cluster(Uuid),
    Server(Uuid),
}

impl GateResource {
    pub(crate) fn kind(self) -> &'static str {
        match self {
            GateResource::Cluster(_) => "cluster",
            GateResource::Server(_) => "server",
        }
    }

    pub(crate) fn id(self) -> Uuid {
        match self {
            GateResource::Cluster(id) | GateResource::Server(id) => id,
        }
    }
}

/// VEZHA-81, database form of the hidden-owner question for the handlers and helpers that cannot
/// take the rank of [`get_caller_cluster_role_db`] (they answer a role string, a bool, a 403 of
/// their own, or admit grant holders differently): is the cluster hidden from the caller because
/// its owner is deleted? The one place that maps a failed read (500 "failed to check cluster
/// owner standing"); the rule itself is [`OwnerState::hides_cluster_from_members`] (the domain's), applied to the standing the
/// access port reads (PG2b; the agent side and the membership helper `has_cluster_membership` still read it through
/// [`owner_standing::cluster_hidden_from_caller`], the one statement they share). A platform admin is never refused and a cluster
/// that does not exist is not "hidden" (the caller's own checks answer for it): as before, in both cases without a read for the
/// admin.
pub(crate) async fn cluster_hidden_from_caller_db(
    state: &AppState,
    cluster_id: Uuid,
    auth: &AuthContext,
) -> Result<bool, ApiError> {
    if auth.is_admin {
        return Ok(false);
    }
    Ok(state
        .ports
        .cluster_access
        .owner(cluster_id)
        .await
        .map_err(access_read_failed("failed to check cluster owner standing"))?
        .is_some_and(|owner| owner.state.hides_cluster_from_members()))
}

/// Returns the caller's cluster role rank via DB lookup.
/// Owner is derived from `clusters.owner_id`, other roles from `cluster_members`.
/// Platform admins get Owner-equivalent rank.
/// Returns `None` if the caller has no access.
///
/// VEZHA-81 (an orchestrator default pending the owner's veto, TESTING.md "VEZHA-81"): when the
/// cluster's OWNER is a deleted customer, everybody but a platform admin has no access (`None`,
/// the non-member answer of every route; nothing says why), whatever the member, grant or owner
/// rows say. This is the central place of the rule for the role-based routes; the other
/// membership helpers ask [`cluster_hidden_from_caller`]
/// (the guard `cluster_access_is_decided_only_by_the_central_helpers` lists them all).
pub(crate) async fn get_caller_cluster_role_db(
    state: &AppState,
    cluster_id: Uuid,
    auth: &AuthContext,
) -> Result<Option<u8>, ApiError> {
    let access = &state.ports.cluster_access;
    // the cluster, its owner and the owner's standing (one read): a cluster that is not there has no role for anybody, a platform
    // admin included
    let Some(owner) = access
        .owner(cluster_id)
        .await
        .map_err(access_read_failed("failed to load cluster for role check"))?
    else {
        return Ok(None);
    };
    if auth.is_admin {
        return Ok(Some(cluster_role_rank("Owner")));
    }
    if owner.state.hides_cluster_from_members() {
        return Ok(None);
    }
    if owner.id == auth.user_id {
        return Ok(Some(cluster_role_rank("Owner")));
    }
    if let Some(role) = access
        .member_role(cluster_id, auth.user_id)
        .await
        .map_err(access_read_failed("failed to load member role"))?
    {
        return Ok(Some(cluster_role_rank(&role)));
    }
    // TASK-039-J — grant-holders "act as owner" per product intent.
    // Owner-equivalent rank lets them do everything an owner can:
    // manage members, change cluster config, open terminals, etc.
    // The one carve-out — "except removing the owner from cluster
    // users" — is already enforced by the explicit
    // `if user_id == owner_id` check in `remove_cluster_member`,
    // which fires before any rank comparison and applies to every
    // caller including platform admins.
    // (Older deployments without the grants table — no access: the port answers `false`, not an error.)
    let holds_grant = access
        .holds_grant(cluster_id, auth.user_id)
        .await
        .map_err(access_read_failed("failed to load access grant"))?;
    Ok(holds_grant.then(|| cluster_role_rank("Owner")))
}
