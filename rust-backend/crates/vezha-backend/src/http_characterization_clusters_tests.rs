//! HTTP characterization suite 2: clusters and servers (VEZHA-45).
//!
//! Pins what the business-api router answers TODAY for cluster and server
//! management - status, selected headers, body, error code, and (for writes)
//! the database state left behind - so that the refactor (VEZHA-30/37) that
//! moves these handlers fails a test with a readable diff when anything
//! changes. Nothing here says the behaviour is right: what looks wrong is left
//! alone and listed in [`PINNED_QUESTIONABLE`], so fixing it later flips a
//! snapshot on purpose. The case DSL, the runner and the guards are
//! `characterization`; the database world is `cluster_fixture`.
//!
//! # Scope (the in-scope predicate is [`in_scope`])
//!
//! Every route under `/api/clusters` that manages clusters, members,
//! invitations, servers, their OTPs and licences, and reads their stats, audit
//! log and metric ranges:
//!
//! * `POST|GET /api/clusters`, `GET|PUT|DELETE /api/clusters/{id}`,
//!   `GET .../my-role`, `.../stats`, `.../audit`
//! * `GET|POST .../members`, `PUT|DELETE .../members/{user_id}`
//! * `GET .../invitations`, `PUT|DELETE .../invitations/{invitation_id}`
//! * `GET .../servers`, `POST .../servers/generate-otp`,
//!   `GET|PUT|DELETE .../servers/{server_id}`, `PUT .../pause`,
//!   `POST .../upgrade`, `POST .../reconnect-otp`,
//!   `GET|POST .../license-assignments`, `GET .../license-log`,
//!   `GET .../metrics-range`, `GET .../historical-metrics`
//!
//! Deliberately NOT here (see `characterization::DEFERRED_GROUPS`, each owned
//! by a later suite): alert rules and alert-rule groups, incidents, process
//! favorites, everything under `.../servers/{id}/` that talks to the agent or
//! streams (live telemetry, the historical-metrics SSE stream, services,
//! docker, web stats / forensic reports, integrity, terminal and vnc
//! websockets), `/api/alert-rules`, `/api/notifications/*`,
//! `/api/platform-admin/*`, `/api/prometheus/*`.
//!
//! # What is recorded
//!
//! * **Cases** (`snapshots/clusters_servers/<case>.snap`): one request, the
//!   status, headers and body; writes also record `rows before -> after` of
//!   the tables they touch (these handlers run several statements WITHOUT a
//!   transaction, so what they leave behind is behaviour).
//! * **Matrices** (`matrix_<route>.snap`): every in-scope route against the
//!   actors anonymous / platform admin / cluster owner / Admin / Manager /
//!   Viewer / outsider / blocked / deleted. Read routes share one database;
//!   write routes run every cell on its own copy, and the row shows which
//!   cells changed the database. Two in-memory sweeps run in every plain
//!   `cargo test`.
//! * Every in-scope route has at least one recorded success AND one denial
//!   (guard `every_route_has_a_recorded_success_and_denial`, which reads the
//!   snapshot files).
//!
//! # Method
//!
//! Expected statuses were derived by RUNNING the code and then cross-checked
//! against `cluster_role_rank`, `get_caller_cluster_role_db`,
//! `has_cluster_access_db`, `require_server_cluster_admin_db` and the handlers
//! (see the table in [`PINNED_QUESTIONABLE`] for every place the two disagree
//! with what one would expect).
//!
//! # Determinism
//!
//! Ids are random per database and appear as `<owner>`, `<cluster-a>`,
//! `<server-web>` ... (named ids, see `snapshot::Normalizer::with_names`);
//! timestamps, dates, OTP codes and tokens are normalised. Every mutating case
//! has its own database, so cases are order-independent.

use axum::http::StatusCode;
use sha2::{Digest, Sha256};

use super::characterization::{
    Actor, Built, Case, Db, Env, FAKE_AGENT_BINARY, LINUX_AGENT_FILE, Matrix, PUBLIC_BASE_URL,
    Suite, TestDirs, Tier, Who, assert_case_names_unique_and_snapshot_safe,
    assert_clean_environment, assert_every_case_has_a_recorded_snapshot,
    assert_every_route_has_a_success_and_a_denial, assert_in_scope_routes_covered_or_listed,
    assert_no_orphan_snapshots, assert_reasons_documented, build_database_app, call, case, code_of,
    matrix, run_suite, scalar, token_spec,
};
use super::cluster_fixture;
use super::http_harness::{TestRequest, next_client_ip};
use super::oidc_stub::TokenSpec;

mod keyed_upgrade;
mod qa_first_sign_in_race;
mod qa_vezha75;
mod qa_vezha76;
mod tl_upsert_retry_bounds;
mod vezha70;
mod vezha70_qa;
mod vezha77;

const SUITE_NAME: &str = "clusters_servers";

/// In-scope routes that no case covers, as `("METHOD path", reason)`.
const UNCOVERED_ROUTES: &[(&str, &str)] = &[];

/// Branches of covered routes that are deliberately NOT characterised, with the
/// reason. Documentation only (nothing can enumerate branches).
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "in-memory authorisation (`has_cluster_access`, `get_caller_cluster_role_mem`) against an existing cluster",
        "all role matrices run on the database-backed twins (DB-tier apps always have a business DB); the in-memory twins are only reached by the \
         anonymous/plain-user sweeps, which create no cluster. Without a business database several routes skip authorisation entirely (VEZHA-64); \
         a mutation of the in-memory twins is not caught by any test",
    ),
    (
        "GET /api/clusters, GET /api/clusters/{id}: legacy `cluster_access_grants` branch",
        "BUSINESS_SCHEMA_SQL never creates cluster_access_grants (an older deployment table); the handlers fall back on 'undefined table', \
         which is what is pinned. Grant-holders 'act as owner' (TASK-039-J) only exists on databases that still have the table",
    ),
    (
        "POST /api/clusters: legacy `customers`/`users` mirror (ensure_legacy_user_row)",
        "only runs when both legacy tables exist; a pristine business schema has neither, so the branch is a no-op here",
    ),
    (
        "DELETE .../servers/{id}: legacy `enrollment_otps` and `server_certificates` cleanup",
        "neither table is in BUSINESS_SCHEMA_SQL (or anywhere in this repository; only the retired .NET InitialCreate migration made them); the handler's old best-effort deletes of them cannot be part of the one `WITH ... DELETE` statement of VEZHA-68 (a missing table would fail it), so the server delete keeps ONE guarded best-effort delete of `enrollment_otps` (the table whose foreign key blocks the server's row) before it, run only when `to_regclass` finds the table; `a_server_delete_on_a_database_with_the_legacy_enrollment_otps_table_still_works` creates the table with the old shape. `server_certificates` cascades and needs none",
    ),
    (
        "GET .../servers/{id}/license-log with rows",
        "daily_license_logs is not in BUSINESS_SCHEMA_SQL (created elsewhere); on a pristine schema the route always answers []",
    ),
    (
        "POST .../servers/{id}/upgrade: relay over NATS when the agent is not on this instance",
        "needs a NATS server; the suite pins the not-connected answer (502) and the direct dispatch to a connected agent",
    ),
    (
        "GET .../servers/{id}: web-discovery enrichment from the latest telemetry sample",
        "the sample lives in the in-process agent hub, written by the gRPC ingest path; no telemetry is fed here, so the optional fields are absent",
    ),
    (
        "stats / metrics-range / historical-metrics against TimescaleDB",
        "the metrics database is a plain-Postgres stand-in (no hypertable, no continuous aggregate, no compression or retention policy); the handlers' SQL is plain, so responses are pinned, storage behaviour is not",
    ),
    (
        "pool exhaustion / database errors (500 0x00FF0002)",
        "needs fault injection into the connection pool; only the 500 produced by a foreign-key violation is pinned",
    ),
    (
        "Keycloak admin API, SMTP, Redis",
        "none of the in-scope handlers calls them: member invitations only INSERT a row (no mail is sent), user block/disable and registration are platform-admin and auth routes (other suites)",
    ),
];

/// Pinned behaviour that looks wrong. Snapshots record it as is; changing it is
/// a deliberate decision. Each entry names the snapshots that show it.
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    // Tracker: umbrella VEZHA-65 (closed out in TESTING.md, "VEZHA-65": nothing of its scope was left
    // open on the tip, no row of this table flips with it); defects VEZHA-66 (alias 500: fixed in VEZHA-169), 67 (licence
    // left deactivated on failure: fixed, one statement), 68 (otps rows left behind: fixed, one statement each), 69 ({cluster_id}
    // ignored in the path: fixed in VEZHA-145), 70 (invitations: fixed in VEZHA-70, see TESTING.md), 71 (dropped response fields: fixed in VEZHA-71),
    // 73 (foreign licence: fixed, only the platform-admin exemption stays pinned), 74 (upgrade
    // sidecar path / 500 / debug text: fixed in VEZHA-74, `upgrade_agent_binary_not_installed`
    // is now a 503 `0x000D0017` and `upgrade_agent_unsupported_os` has plain text; the pin is
    // gone), 75 (stats and metrics without a metrics DB), 76 (licence date gap).
    (
        "stats_as_viewer / stats_counts_servers_online_from_the_metrics_database",
        "FIXED by VEZHA-75 (orchestrator default pending owner veto, rust-backend/TESTING.md): onlineServers was 1 without a metrics database (last_seen_at) and 2 with one (metric samples), and a paused server counted as online. Now it is ONE definition independent of the metrics database: the servers of the cluster that are not paused and whose `last_seen_at` is newer than the cluster's offline threshold (shared state: the agent hub is per process and the API process's hub is empty in production; BERSERK fix batch 1); both snapshots read 1 (web-01 is fresh, db-01 is paused) and the tests `online_servers_is_the_unpaused_servers_seen_within_the_threshold_with_or_without_a_metrics_database` and `online_servers_counts_an_agent_connected_to_another_process_and_ignores_the_local_hub` pin paused / threshold / never seen / another hub. STILL PINNED, owner note: with a business DB but no metrics DB the metrics routes (metrics-range, historical-metrics) answer 200 empty. The snapshot name `stats_counts_servers_online_from_the_metrics_database` is historical",
    ),
    // ---- looks like a bug ---------------------------------------------------
    (
        "assign_a_licence_of_another_customer_as_platform_admin_is_accepted / matrix_post_license_assignment_of_another_customer",
        "a licence of another customer is refused for a cluster owner or Admin (404 0x00080039, VEZHA-73) but a platform admin may still attach ANY customer's licence to ANY server (201): the exemption is today's behaviour, kept on purpose and pinned; whether it is intended is a product question (a platform admin's own route, issue-license, always issues to the cluster owner)",
    ),
    (
        "delete_server_as_owner_cascades_to_its_dependents / delete_cluster_as_owner_cascades_to_its_dependents",
        "FIXED by VEZHA-68 (it was: server delete ran several statements without a transaction and both deletes left the unified `otps` rows behind, `server_reconnect` / `cluster_join` pointing at a deleted subject). Now `delete_server` is ONE `WITH ... DELETE` statement (incident events, incidents, the server's `server_reconnect` code, the server's row) and `delete_cluster` removes the cluster's `cluster_join` code in the same single statement as its row (no BEGIN on the shared connection); the unified `otps` rows count 1 -> 0 in both snapshots, the guards and responses are unchanged. Proof: these snapshots and the tests `a_server_delete_removes_its_reconnect_code_and_leaves_every_other_row`, `a_cluster_delete_removes_its_join_code_and_leaves_every_other_row` and `a_failing_step_of_a_server_or_cluster_delete_leaves_nothing_deleted`",
    ),
    // ---- access rules that look inconsistent -------------------------------
    (
        "matrix_get_servers / matrix_get_server vs matrix_get_historical_metrics / matrix_get_metrics_range / matrix_get_license_assignments / matrix_get_license_log",
        "any member (Viewer, Manager) can read a server, but metric ranges, historical metrics, licence assignments and the licence log need cluster Admin (require_server_cluster_admin_db): a Viewer sees the server and not its history; read access is not one rule across the read routes",
    ),
    (
        "matrix_post_generate_otp / matrix_post_reconnect_otp / generate_join_otp_as_viewer_is_denied / generate_reconnect_otp_as_viewer_is_denied",
        "OPEN PRODUCT QUESTION (VEZHA-197): minting the OTP that enrols a new server (join) or re-enrols an existing one (reconnect) used to need cluster membership only, so a Viewer got a live code. It now needs Admin or Owner (`OTP_MINT_MIN_ROLE`, 403 0x0003002A join / 0x0003002C reconnect on the database path, 0x0003002B / 0x0003002D in memory): Manager and Viewer are refused, platform admins and grant holders rank as Owner. Admin is the tech lead's working decision, in step with the other server writes; a Manager could enrol a server before, and the spec only says 'User' (UC-004), so whether Manager should keep it is the owner's call: flip the one constant and the Manager rows of these two matrices",
    ),
    (
        "matrix_get_audit / audit_as_viewer_is_denied / audit_as_manager_is_denied",
        "the cluster audit log needs the Owner or Admin role since VEZHA-138 (it was readable by every member, a Viewer included, and its rows can hold a password typed at a sudo prompt: see the streaming suite); the membership and server writes in this suite write NO audit row (audit rows 2 -> 2 in every write case): only incident acknowledgement and a few others do",
    ),
    (
        "matrix_get_clusters / list_clusters_as_platform_admin_sees_only_its_own",
        "a platform admin can open any cluster (get_cluster, members, servers ...) but GET /api/clusters lists only clusters it owns or belongs to, so an admin cannot discover clusters the UI would let it open",
    ),
    (
        "matrix_delete_cluster / delete_cluster_as_platform_admin_is_denied",
        "only the owner can delete a cluster: platform admins and cluster Admins get 403 0x0002000C (everything else platform admins do bypasses the checks); there is no ownership transfer route in scope, so an abandoned cluster with servers cannot be removed through the API",
    ),
    (
        "matrix_put_cluster",
        "update is allowed for the owner, a platform admin and a literal 'Admin' member, but not for a grant-holder, who has owner rank in every membership route (get_caller_cluster_role_db): two different definitions of 'can manage the cluster'",
    ),
    (
        "get_cluster_unknown_id_is_forbidden_not_404 / update_cluster_unknown_is_not_found / delete_cluster_unknown_is_not_found / my_role_unknown_cluster",
        "an unknown cluster id is 403 on GET /api/clusters/{id} but 404 on PUT, DELETE, my-role and every sub-route; and the membership WRITE routes answer 404 'cluster not found' to an outsider where the reads answer 403 (matrix_post_member, matrix_get_members)",
    ),
    (
        "get_server_through_another_clusters_path_is_refused_like_an_unknown_server / delete_server_through_another_clusters_path_is_refused_like_an_unknown_server / get_server_of_a_cluster_the_caller_cannot_access_is_denied",
        "FIXED by VEZHA-145 (it was: every server route ignored {cluster_id} in the path, so /clusters/B/servers/<server of A> worked for someone who may access A, and the URL could not scope an authorisation or an audit entry). Now a path whose cluster is not the server's cluster answers exactly like an unknown server id of the route (404, before membership and role), for every caller including a platform admin; access is still decided by the server's own cluster. Proof: these snapshots and the dedicated tests of suite 5 (every_server_route_through_the_path_of_another_cluster_is_refused_like_an_unknown_server)",
    ),
    // ---- rank rules and dead code -------------------------------------------
    (
        "update_member_role_admin_demotes_another_admin / remove_member_equal_rank_is_denied",
        "an Admin may change the role of another Admin (even demote them) but may not remove one: update_member_role has no target-rank check, remove_cluster_member has; the two rules disagree",
    ),
    (
        "remove_member_a_viewer_cannot_leave / remove_member_an_admin_can_remove_itself",
        "self-removal is allowed only to Admins (the caller must already outrank Viewer / Manager to reach the handler's rule), so ordinary members cannot leave a cluster",
    ),
    (
        "(no case can reach it) 0x00020014, 0x0002002B, 0x00020043",
        "dead branches: 'cannot grant/assign a role higher than own' can never fire (callers are Owner-rank or Admin, and Owner is not a valid role to grant); 0x00020016 'invitation already pending' is REACHABLE since VEZHA-70 (unique index on (cluster_id, lower(email)), add_member_duplicate_invitation_is_a_conflict)",
    ),
    // VEZHA-70: the pin "an_invitation_is_never_accepted_when_the_invited_person_signs_in" is
    // gone on purpose: a pending invitation now becomes a membership at the sign-in of a
    // VERIFIED e-mail (no mail is sent still).
    // ---- validation and shape ----------------------------------------------
    (
        "create_cluster_empty_name_and_negative_threshold_are_accepted / update_cluster_*",
        "no validation of cluster name (empty accepted) or offlineThresholdSeconds (negative accepted) on create or update",
    ),
    (
        "create_cluster_bad_body_is_rejected_before_authentication / create_cluster_missing_name",
        "for a caller WITH a credential the body extractor refusals are the framework's text/plain 4xx, not the {code,error} envelope; FIXED for the anonymous caller by VEZHA-94 (layer auth_first.rs: create_cluster_bad_body_is_rejected_before_authentication is a 401 now)",
    ),
    (
        "list_members_as_viewer",
        "the member list shows blocked and deleted accounts as ordinary members, and createdAt is the USER's creation time (there is no membership timestamp); adding a member does not look at the target's blocked / deleted state",
    ),
    (
        "audit_as_cluster_admin",
        "the audit item field `actorId` carries the actor's EMAIL (falling back to the id, then to an em dash) while `resourceId` carries an id",
    ),
    (
        "matrix_memory_plain_user_every_route / stats_in_memory_needs_a_database",
        "without a business database (a dev fallback) several routes skip authorisation entirely (invitations, licence assignments, licence log, metrics answer 200 empty to any signed-in user), stats answers 500 'no database', invitation updates answer 404 'not supported'",
    ),
    (
        "matrix_post_cluster",
        "any signed-in, non-blocked user can create a cluster and becomes its owner (no limit, no licence check)",
    ),
];

/// Snapshots written by dedicated tests rather than by the case table: none.
const EXTRA_SNAPSHOTS: &[&str] = &[];

pub(crate) static SUITE: Suite = Suite {
    name: SUITE_NAME,
    in_scope,
    cases,
    matrices,
    seed: cluster_fixture::seed,
    seed_metrics: Some(cluster_fixture::seed_metrics),
    metrics_note: "recent samples for both servers of cluster A",
    db_note: "database: disposable Postgres with the cluster fixture (9 users, clusters A/B/C, servers web-01/db-01/b-01)",
    strict_coverage: true,
    uncovered_routes: UNCOVERED_ROUTES,
    uncovered_behaviours: UNCOVERED_BEHAVIOURS,
    pinned: PINNED_QUESTIONABLE,
    extra_snapshots: EXTRA_SNAPSHOTS,
};

/// The in-scope predicate: the cluster and server MANAGEMENT routes listed in
/// the module header. Matched on path segments after `/api/clusters`.
fn in_scope(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/clusters") else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').skip(1).collect();
    matches!(
        segments.as_slice(),
        [] | [_]
            | [
                _,
                "my-role" | "members" | "invitations" | "stats" | "audit" | "servers"
            ]
            | [_, "members" | "invitations", _]
            | [_, "servers", _]
            | [
                _,
                "servers",
                _,
                "pause"
                    | "upgrade"
                    | "reconnect-otp"
                    | "license-assignments"
                    | "license-log"
                    | "metrics-range"
                    | "historical-metrics"
            ]
    )
}

#[test]
fn the_in_scope_predicate_selects_the_management_routes_only() {
    for path in [
        "/api/clusters",
        "/api/clusters/{cluster_id}",
        "/api/clusters/{cluster_id}/my-role",
        "/api/clusters/{cluster_id}/members/{user_id}",
        "/api/clusters/{cluster_id}/invitations/{invitation_id}",
        "/api/clusters/{cluster_id}/servers",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
        "/api/clusters/{cluster_id}/stats",
        "/api/clusters/{cluster_id}/audit",
    ] {
        assert!(in_scope(path), "{path}");
    }
    for path in [
        "/api/clusters/{cluster_id}/incidents",
        "/api/clusters/{cluster_id}/alert-rules",
        "/api/clusters/{cluster_id}/process-favorites/{favorite_id}",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
        "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream",
        "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
        "/api/alert-rules",
        "/api/platform-admin/users",
        "/api/auth/me",
        "/healthz",
        "",
    ] {
        assert!(!in_scope(path), "{path}");
    }
}

#[test]
fn in_scope_routes_are_covered_or_listed() {
    assert_in_scope_routes_covered_or_listed(&SUITE);
}

#[test]
fn every_route_has_a_recorded_success_and_denial() {
    assert_every_route_has_a_success_and_a_denial(&SUITE);
}

#[test]
fn case_names_are_unique_and_snapshot_safe() {
    assert_case_names_unique_and_snapshot_safe(&SUITE);
}

#[test]
fn every_recorded_snapshot_belongs_to_a_case_or_matrix() {
    assert_no_orphan_snapshots(&SUITE);
}

#[test]
fn every_case_and_matrix_has_a_recorded_snapshot() {
    assert_every_case_has_a_recorded_snapshot(&SUITE);
}

#[test]
fn uncovered_and_pinned_entries_are_documented_with_a_reason() {
    assert_reasons_documented(&SUITE);
}

#[tokio::test]
async fn in_memory_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Memory).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Database).await;
}

// ---------------------------------------------------------------------------
// Routes, bodies and probes
// ---------------------------------------------------------------------------

const CLUSTERS: &str = "/api/clusters";
const CLUSTER: &str = "/api/clusters/{cluster_id}";
const MY_ROLE: &str = "/api/clusters/{cluster_id}/my-role";
const MEMBERS: &str = "/api/clusters/{cluster_id}/members";
const MEMBER: &str = "/api/clusters/{cluster_id}/members/{user_id}";
const INVITATIONS: &str = "/api/clusters/{cluster_id}/invitations";
const INVITATION: &str = "/api/clusters/{cluster_id}/invitations/{invitation_id}";
const SERVERS: &str = "/api/clusters/{cluster_id}/servers";
const GENERATE_OTP: &str = "/api/clusters/{cluster_id}/servers/generate-otp";
const SERVER: &str = "/api/clusters/{cluster_id}/servers/{server_id}";
const PAUSE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/pause";
const UPGRADE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/upgrade";
const RECONNECT_OTP: &str = "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp";
const ASSIGNMENTS: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments";
const LICENSE_LOG: &str = "/api/clusters/{cluster_id}/servers/{server_id}/license-log";
const METRICS_RANGE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range";
const HISTORICAL: &str = "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics";
const STATS: &str = "/api/clusters/{cluster_id}/stats";
const AUDIT: &str = "/api/clusters/{cluster_id}/audit";

const NEW_CLUSTER: &str = r#"{"name":"New cluster","offlineThresholdSeconds":300}"#;
const RENAME: &str = r#"{"name":"Renamed"}"#;
const ADD_VIEWER: &str = r#"{"email":"outsider@vezha.test","role":"Viewer"}"#;
const ROLE_MANAGER: &str = r#"{"role":"Manager"}"#;
const ROLE_VIEWER: &str = r#"{"role":"Viewer"}"#;
const RENAME_SERVER: &str = r#"{"name":"web-renamed"}"#;
const PAUSE_ON: &str = r#"{"platformPaused":true}"#;
const ASSIGN_SPARE: &str = r#"{"licenseId":"{spare_license_id}"}"#;

const P_CLUSTERS: (&str, &str) = ("clusters", "SELECT count(*) FROM clusters");
const P_MEMBERS_A: (&str, &str) = (
    "members of cluster A",
    "SELECT count(*) FROM cluster_members WHERE cluster_id = '{cluster_id}'",
);
const P_INVITATIONS_A: (&str, &str) = (
    "invitations of cluster A",
    "SELECT count(*) FROM cluster_invitations WHERE cluster_id = '{cluster_id}'",
);
const P_AUDIT_A: (&str, &str) = (
    "audit rows of cluster A",
    "SELECT count(*) FROM audit_log WHERE cluster_id = '{cluster_id}'",
);
const P_SERVERS_A: (&str, &str) = (
    "servers of cluster A",
    "SELECT count(*) FROM servers WHERE cluster_id = '{cluster_id}'",
);

/// Everything a server deletion can touch.
const SERVER_DEPENDENTS: &[(&str, &str)] = &[
    P_SERVERS_A,
    (
        "incidents of server web",
        "SELECT count(*) FROM incidents WHERE server_id = '{server_id}'",
    ),
    (
        "incidents of cluster A",
        "SELECT count(*) FROM incidents WHERE cluster_id = '{cluster_id}'",
    ),
    (
        "incident events",
        "SELECT count(*) FROM incident_events WHERE incident_id = '{incident_id}'",
    ),
    (
        "incident metric snapshots",
        "SELECT count(*) FROM incident_metric_snapshots WHERE incident_id = '{incident_id}'",
    ),
    (
        "reconnect OTPs",
        "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}'",
    ),
    (
        "reconnect OTPs (unified otps table)",
        "SELECT count(*) FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'",
    ),
    (
        "license assignments",
        "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'",
    ),
    (
        "licenses of the owner",
        "SELECT count(*) FROM licenses WHERE customer_id = '{owner_user_id}'",
    ),
    P_AUDIT_A,
];

/// Everything a cluster deletion can touch (cluster C: no servers).
const CLUSTER_DEPENDENTS: &[(&str, &str)] = &[
    P_CLUSTERS,
    (
        "members of cluster C",
        "SELECT count(*) FROM cluster_members WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "invitations of cluster C",
        "SELECT count(*) FROM cluster_invitations WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "join OTPs of cluster C",
        "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "join OTPs (unified otps table)",
        "SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}'",
    ),
    (
        "alert rules of cluster C",
        "SELECT count(*) FROM alert_rules WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "process favorites of cluster C",
        "SELECT count(*) FROM process_favorites WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "incidents of cluster C",
        "SELECT count(*) FROM incidents WHERE cluster_id = '{empty_cluster_id}'",
    ),
    (
        "audit rows of cluster C",
        "SELECT count(*) FROM audit_log WHERE cluster_id = '{empty_cluster_id}'",
    ),
];

const DB_ACTORS: &[Actor] = &[
    Actor::Anonymous,
    Actor::As(Who::Admin),
    Actor::As(Who::Owner),
    Actor::As(Who::ClusterAdmin),
    Actor::As(Who::Manager),
    Actor::As(Who::Viewer),
    Actor::As(Who::Outsider),
    Actor::As(Who::Blocked),
    Actor::As(Who::Deleted),
];

/// (VEZHA-78 F8) The callers that can reach the rank check of a member change:
/// the platform admin, the owner, an Admin member and a Manager (refused by the
/// role gate before any rank is compared).
const RANK_ACTORS: &[Actor] = &[
    Actor::As(Who::Admin),
    Actor::As(Who::Owner),
    Actor::As(Who::ClusterAdmin),
    Actor::As(Who::Manager),
];

/// (VEZHA-78 F8) The member a rank-versus-target matrix changes, by rank: the
/// owner, an Admin member (the caller's own row), a SECOND Admin member (a peer: the
/// fixture's blocked user is an Admin member of cluster A, and it is only the target
/// here, it never calls: VEZHA-78 QA), a Manager member and a Viewer member of cluster A.
const MEMBER_BY_RANK: [&str; 5] = [
    "/api/clusters/{cluster_id}/members/{owner_user_id}",
    "/api/clusters/{cluster_id}/members/{admin_user_id}",
    "/api/clusters/{cluster_id}/members/{blocked_user_id}",
    "/api/clusters/{cluster_id}/members/{manager_user_id}",
    "/api/clusters/{cluster_id}/members/{user_id}",
];

const ANONYMOUS_ONLY: &[Actor] = &[Actor::Anonymous];
const MEMORY_USER_ONLY: &[Actor] = &[Actor::As(Who::User)];

/// Every in-scope route with a body that gets past the extractor, for the two
/// in-memory sweeps.
const ALL_ROUTES: &[(&str, &str, Option<&str>)] = &[
    ("POST", CLUSTERS, Some(NEW_CLUSTER)),
    ("GET", CLUSTERS, None),
    ("GET", CLUSTER, None),
    ("PUT", CLUSTER, Some(RENAME)),
    ("DELETE", CLUSTER, None),
    ("GET", MY_ROLE, None),
    ("GET", STATS, None),
    ("GET", AUDIT, None),
    ("GET", MEMBERS, None),
    ("POST", MEMBERS, Some(ADD_VIEWER)),
    ("PUT", MEMBER, Some(ROLE_MANAGER)),
    ("DELETE", MEMBER, None),
    ("GET", INVITATIONS, None),
    ("PUT", INVITATION, Some(ROLE_MANAGER)),
    ("DELETE", INVITATION, None),
    ("GET", SERVERS, None),
    ("POST", GENERATE_OTP, None),
    ("GET", SERVER, None),
    ("PUT", SERVER, Some(RENAME_SERVER)),
    ("DELETE", SERVER, None),
    ("PUT", PAUSE, Some(PAUSE_ON)),
    ("POST", UPGRADE, None),
    ("POST", RECONNECT_OTP, None),
    ("GET", ASSIGNMENTS, None),
    (
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"00000000-0000-0000-0000-000000000000"}"#),
    ),
    ("GET", LICENSE_LOG, None),
    ("GET", METRICS_RANGE, None),
    ("GET", HISTORICAL, None),
];

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

fn cases() -> Vec<Case> {
    let mut all = memory_cases();
    all.extend(database_cases());
    all
}

/// Cases that need no database: they run in every `cargo test`.
fn memory_cases() -> Vec<Case> {
    let user = Who::User;
    vec![
        case("create_cluster_in_memory", "POST", CLUSTERS)
            .bearer_of(user)
            .json(NEW_CLUSTER),
        case("create_cluster_without_token", "POST", CLUSTERS).json(NEW_CLUSTER),
        case(
            "create_cluster_bad_body_is_rejected_before_authentication",
            "POST",
            CLUSTERS,
        )
        .json("{}"),
        case("list_clusters_in_memory", "GET", CLUSTERS).bearer_of(user),
        case(
            "get_cluster_in_memory_unknown_id_is_forbidden",
            "GET",
            CLUSTER,
        )
        .bearer_of(user),
        case(
            "get_cluster_invalid_uuid",
            "GET",
            "/api/clusters/not-a-uuid",
        )
        .bearer_of(user),
        case("update_cluster_invalid_chart_ids", "PUT", CLUSTER)
            .bearer_of(user)
            .json(r#"{"selectedCharts":["cpu","no-such-chart"]}"#),
        case("members_in_memory_unknown_cluster", "GET", MEMBERS).bearer_of(user),
        case("add_member_invalid_role", "POST", MEMBERS)
            .bearer_of(user)
            .json(r#"{"email":"x@vezha.test","role":"Owner"}"#),
        case("invitations_in_memory_list_is_empty", "GET", INVITATIONS).bearer_of(user),
        case("invitations_in_memory_are_not_supported", "PUT", INVITATION)
            .bearer_of(user)
            .json(ROLE_MANAGER),
        case("stats_in_memory_needs_a_database", "GET", STATS).bearer_of(user),
        case(
            "license_assignment_in_memory_needs_a_database",
            "POST",
            ASSIGNMENTS,
        )
        .bearer_of(user)
        .json(r#"{"licenseId":"00000000-0000-0000-0000-000000000000"}"#),
        case("upgrade_in_memory_unknown_server", "POST", UPGRADE).bearer_of(user),
    ]
}

/// Cases that need the disposable Postgres. A case that changes the database
/// has its own copy (`own_db`); the others share one.
fn database_cases() -> Vec<Case> {
    let mut all = Vec::new();
    all.extend(cluster_cases());
    all.extend(member_cases());
    all.extend(invitation_cases());
    all.extend(server_cases());
    all.extend(otp_and_upgrade_cases());
    all.extend(license_cases());
    all.extend(read_model_cases());
    // A request that can write never shares a database, even when it is
    // EXPECTED to be denied: if a regression let it through, the damage must
    // stay in its own copy instead of cascading into the cases that share.
    for case in &mut all {
        if case.method != "GET" && case.db == Db::Shared {
            case.db = Db::Own;
        }
    }
    all
}

/// `GET /api/clusters/{unknown}`-style path with an id no row has.
const UNKNOWN_CLUSTER: &str = "/api/clusters/00000000-0000-4000-8000-00000000dead";

fn cluster_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- POST /api/clusters ----------------------------------------
        case("create_cluster_ok", "POST", CLUSTERS)
            .bearer_of(Outsider)
            .json(NEW_CLUSTER)
            .own_db()
            .probes(&[
                P_CLUSTERS,
                (
                    "cluster_members rows (the creator is NOT stored as a member)",
                    "SELECT count(*) FROM cluster_members",
                ),
            ]),
        case("create_cluster_default_threshold", "POST", CLUSTERS)
            .bearer_of(Outsider)
            .json(r#"{"name":"Plain"}"#)
            .own_db(),
        case(
            "create_cluster_empty_name_and_negative_threshold_are_accepted",
            "POST",
            CLUSTERS,
        )
        .bearer_of(Outsider)
        .json(r#"{"name":"","offlineThresholdSeconds":-5}"#)
        .own_db()
        .probe(P_CLUSTERS.0, P_CLUSTERS.1),
        case("create_cluster_missing_name", "POST", CLUSTERS)
            .bearer_of(Outsider)
            .json(r#"{"offlineThresholdSeconds":5}"#)
            .shared_db()
            .probe(P_CLUSTERS.0, P_CLUSTERS.1),
        case("create_cluster_blocked_user", "POST", CLUSTERS)
            .bearer_of(Blocked)
            .json(NEW_CLUSTER)
            .shared_db()
            .probe(P_CLUSTERS.0, P_CLUSTERS.1),
        // ---- GET /api/clusters -----------------------------------------
        case("list_clusters_as_owner", "GET", CLUSTERS)
            .bearer_of(Owner)
            .shared_db(),
        case("list_clusters_as_member", "GET", CLUSTERS)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_clusters_as_outsider_is_empty", "GET", CLUSTERS)
            .bearer_of(Outsider)
            .shared_db(),
        case("list_clusters_as_platform_admin_sees_only_its_own", "GET", CLUSTERS)
            .bearer_of(Admin)
            .shared_db(),
        case("list_clusters_search_by_name", "GET", "/api/clusters?search=EMPTY")
            .bearer_of(Owner)
            .shared_db(),
        case(
            "list_clusters_search_treats_percent_literally",
            "GET",
            "/api/clusters?search=%25",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- GET /api/clusters/{id} ------------------------------------
        case("get_cluster_as_owner", "GET", CLUSTER)
            .bearer_of(Owner)
            .shared_db(),
        case("get_cluster_as_member", "GET", CLUSTER)
            .bearer_of(Viewer)
            .shared_db(),
        case("get_cluster_as_platform_admin_not_a_member", "GET", CLUSTER)
            .bearer_of(Admin)
            .shared_db(),
        case("get_cluster_as_outsider", "GET", CLUSTER)
            .bearer_of(Outsider)
            .shared_db(),
        case("get_cluster_unknown_id_is_forbidden_not_404", "GET", UNKNOWN_CLUSTER)
            .bearer_of(Owner)
            .shared_db(),
        // ---- GET .../my-role -------------------------------------------
        case("my_role_of_the_owner", "GET", MY_ROLE)
            .bearer_of(Owner)
            .shared_db(),
        case("my_role_of_a_manager", "GET", MY_ROLE)
            .bearer_of(Manager)
            .shared_db(),
        case("my_role_of_a_platform_admin_who_is_not_a_member", "GET", MY_ROLE)
            .bearer_of(Admin)
            .shared_db(),
        case("my_role_of_an_outsider_is_denied", "GET", MY_ROLE)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "my_role_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/my-role",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- PUT /api/clusters/{id} ------------------------------------
        case("update_cluster_as_owner", "PUT", CLUSTER)
            .bearer_of(Owner)
            .json(
                r#"{"name":"Renamed","offlineThresholdSeconds":600,"selectedCharts":["cpu","mem"],"enabledCollectors":["docker"]}"#,
            )
            .own_db(),
        case("update_cluster_as_cluster_admin", "PUT", CLUSTER)
            .bearer_of(ClusterAdmin)
            .json(RENAME)
            .own_db(),
        case("update_cluster_as_manager_is_denied", "PUT", CLUSTER)
            .bearer_of(Manager)
            .json(RENAME)
            .shared_db(),
        case("update_cluster_as_outsider_is_denied", "PUT", CLUSTER)
            .bearer_of(Outsider)
            .json(RENAME)
            .shared_db(),
        case("update_cluster_unknown_is_not_found", "PUT", UNKNOWN_CLUSTER)
            .bearer_of(Owner)
            .json(RENAME)
            .shared_db(),
        case("update_cluster_empty_body_changes_nothing", "PUT", CLUSTER)
            .bearer_of(Owner)
            .json("{}")
            .own_db(),
        case("update_cluster_invalid_chart_ids_in_database_mode", "PUT", CLUSTER)
            .bearer_of(Owner)
            .json(r#"{"selectedCharts":["nope"]}"#)
            .shared_db(),
        // ---- DELETE /api/clusters/{id} ---------------------------------
        case("delete_cluster_as_owner_cascades_to_its_dependents", "DELETE", "/api/clusters/{empty_cluster_id}")
            .bearer_of(Owner)
            .own_db()
            .probes(CLUSTER_DEPENDENTS),
        case("delete_cluster_with_servers_is_a_conflict", "DELETE", CLUSTER)
            .bearer_of(Owner)
            .shared_db()
            .probes(&[P_CLUSTERS, P_SERVERS_A, P_MEMBERS_A]),
        case(
            "delete_cluster_as_platform_admin_is_denied",
            "DELETE",
            "/api/clusters/{empty_cluster_id}",
        )
        .bearer_of(Admin)
        .shared_db()
        .probe(P_CLUSTERS.0, P_CLUSTERS.1),
        case(
            "delete_cluster_as_cluster_admin_is_denied",
            "DELETE",
            "/api/clusters/{empty_cluster_id}",
        )
        .bearer_of(ClusterAdmin)
        .shared_db()
        .probe(P_CLUSTERS.0, P_CLUSTERS.1),
        case("delete_cluster_unknown_is_not_found", "DELETE", UNKNOWN_CLUSTER)
            .bearer_of(Owner)
            .shared_db(),
    ]
}

fn member_cases() -> Vec<Case> {
    use Who::*;
    let membership_probes = &[P_MEMBERS_A, P_INVITATIONS_A, P_AUDIT_A];
    vec![
        // ---- GET members -----------------------------------------------
        case("list_members_as_viewer", "GET", MEMBERS)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_members_as_outsider_is_denied", "GET", MEMBERS)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "list_members_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/members",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- POST members ----------------------------------------------
        case("add_member_existing_user", "POST", MEMBERS)
            .bearer_of(Owner)
            .json(ADD_VIEWER)
            .own_db()
            .probes(membership_probes),
        case("add_member_email_is_trimmed_and_lowercased", "POST", MEMBERS)
            .bearer_of(ClusterAdmin)
            .json(r#"{"email":"  Outsider@Vezha.Test ","role":"Manager"}"#)
            .own_db()
            .probes(membership_probes),
        case("add_member_unknown_email_creates_an_invitation", "POST", MEMBERS)
            .bearer_of(Owner)
            .json(r#"{"email":"new.person@vezha.test","role":"Viewer"}"#)
            .own_db()
            .probes(membership_probes),
        case("add_member_duplicate_member_is_a_conflict", "POST", MEMBERS)
            .bearer_of(Owner)
            .json(r#"{"email":"viewer@vezha.test","role":"Viewer"}"#)
            .shared_db()
            .probes(membership_probes),
        case("add_member_duplicate_invitation_is_a_conflict", "POST", MEMBERS)
            .bearer_of(Owner)
            .json(r#"{"email":"pending@vezha.test","role":"Viewer"}"#)
            .own_db()
            .probes(membership_probes),
        case("add_member_role_names_are_case_sensitive", "POST", MEMBERS)
            .bearer_of(Owner)
            .json(r#"{"email":"outsider@vezha.test","role":"admin"}"#)
            .shared_db(),
        case("add_member_as_manager_is_denied", "POST", MEMBERS)
            .bearer_of(Manager)
            .json(ADD_VIEWER)
            .shared_db()
            .probes(membership_probes),
        case("add_member_as_outsider_is_not_found", "POST", MEMBERS)
            .bearer_of(Outsider)
            .json(ADD_VIEWER)
            .shared_db()
            .probes(membership_probes),
        case(
            "add_member_unknown_cluster",
            "POST",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/members",
        )
        .bearer_of(Owner)
        .json(ADD_VIEWER)
        .shared_db(),
        // ---- PUT members/{user_id} -------------------------------------
        case("update_member_role_as_owner", "PUT", MEMBER)
            .bearer_of(Owner)
            .json(ROLE_MANAGER)
            .own_db()
            .probes(&[(
                "Manager members of cluster A",
                "SELECT count(*) FROM cluster_members WHERE cluster_id = '{cluster_id}' AND role = 'Manager'",
            )]),
        case(
            "update_member_role_admin_demotes_another_admin",
            "PUT",
            "/api/clusters/{cluster_id}/members/{blocked_user_id}",
        )
        .bearer_of(ClusterAdmin)
        .json(ROLE_VIEWER)
        .own_db()
        .probes(&[(
            "Admin members of cluster A",
            "SELECT count(*) FROM cluster_members WHERE cluster_id = '{cluster_id}' AND role = 'Admin'",
        )]),
        case(
            "update_member_role_of_the_owner_is_denied",
            "PUT",
            "/api/clusters/{cluster_id}/members/{owner_user_id}",
        )
        .bearer_of(Owner)
        .json(ROLE_VIEWER)
        .shared_db(),
        case(
            "update_member_role_of_a_non_member_is_not_found",
            "PUT",
            "/api/clusters/{cluster_id}/members/{outsider_user_id}",
        )
        .bearer_of(Owner)
        .json(ROLE_VIEWER)
        .shared_db(),
        case("update_member_role_invalid_role", "PUT", MEMBER)
            .bearer_of(Owner)
            .json(r#"{"role":"Owner"}"#)
            .shared_db(),
        case("update_member_role_as_manager_is_denied", "PUT", MEMBER)
            .bearer_of(Manager)
            .json(ROLE_MANAGER)
            .shared_db(),
        // ---- DELETE members/{user_id} ----------------------------------
        case("remove_member_as_owner", "DELETE", MEMBER)
            .bearer_of(Owner)
            .own_db()
            .probes(membership_probes),
        case("remove_member_as_platform_admin_removes_an_admin", "DELETE", "/api/clusters/{cluster_id}/members/{admin_user_id}")
            .bearer_of(Admin)
            .own_db()
            .probes(membership_probes),
        case(
            "remove_member_the_owner_cannot_be_removed",
            "DELETE",
            "/api/clusters/{cluster_id}/members/{owner_user_id}",
        )
        .bearer_of(Owner)
        .shared_db()
        .probes(membership_probes),
        case(
            "remove_member_equal_rank_is_denied",
            "DELETE",
            "/api/clusters/{cluster_id}/members/{blocked_user_id}",
        )
        .bearer_of(ClusterAdmin)
        .shared_db()
        .probes(membership_probes),
        case(
            "remove_member_an_admin_can_remove_itself",
            "DELETE",
            "/api/clusters/{cluster_id}/members/{admin_user_id}",
        )
        .bearer_of(ClusterAdmin)
        .own_db()
        .probes(membership_probes),
        case("remove_member_a_viewer_cannot_leave", "DELETE", MEMBER)
            .bearer_of(Viewer)
            .shared_db()
            .probes(membership_probes),
        case(
            "remove_member_a_non_member_is_not_found",
            "DELETE",
            "/api/clusters/{cluster_id}/members/{outsider_user_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "remove_member_unknown_cluster",
            "DELETE",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/members/{user_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
    ]
}

fn invitation_cases() -> Vec<Case> {
    use Who::*;
    vec![
        case("list_invitations_as_owner", "GET", INVITATIONS)
            .bearer_of(Owner)
            .shared_db(),
        case("list_invitations_as_manager_is_denied", "GET", INVITATIONS)
            .bearer_of(Manager)
            .shared_db(),
        case(
            "list_invitations_as_outsider_is_not_found",
            "GET",
            INVITATIONS,
        )
        .bearer_of(Outsider)
        .shared_db(),
        case("update_invitation_role_as_owner", "PUT", INVITATION)
            .bearer_of(Owner)
            .json(ROLE_MANAGER)
            .own_db()
            .probes(&[P_INVITATIONS_A]),
        case("update_invitation_role_invalid_role", "PUT", INVITATION)
            .bearer_of(Owner)
            .json(r#"{"role":"Owner"}"#)
            .shared_db(),
        case(
            "update_invitation_of_another_cluster_is_not_found",
            "PUT",
            "/api/clusters/{empty_cluster_id}/invitations/{invitation_id}",
        )
        .bearer_of(Owner)
        .json(ROLE_MANAGER)
        .shared_db(),
        case("update_invitation_as_manager_is_denied", "PUT", INVITATION)
            .bearer_of(Manager)
            .json(ROLE_MANAGER)
            .shared_db(),
        case("cancel_invitation_as_owner", "DELETE", INVITATION)
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_INVITATIONS_A, P_AUDIT_A]),
        case(
            "cancel_invitation_unknown_is_not_found",
            "DELETE",
            "/api/clusters/{cluster_id}/invitations/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "cancel_invitation_as_manager_is_denied",
            "DELETE",
            INVITATION,
        )
        .bearer_of(Manager)
        .shared_db()
        .probes(&[P_INVITATIONS_A]),
    ]
}

fn server_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET servers -------------------------------------------------
        case("list_servers_as_viewer", "GET", SERVERS)
            .bearer_of(Viewer)
            .shared_db(),
        case("list_servers_as_outsider_is_denied", "GET", SERVERS)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "list_servers_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/servers",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- GET servers/{id} --------------------------------------------
        case("get_server_as_viewer", "GET", SERVER)
            .bearer_of(Viewer)
            .shared_db(),
        case("get_server_as_outsider_is_denied", "GET", SERVER)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "get_server_unknown_is_not_found",
            "GET",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_server_through_another_clusters_path_is_refused_like_an_unknown_server",
            "GET",
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_server_of_a_cluster_the_caller_cannot_access_is_denied",
            "GET",
            "/api/clusters/{other_cluster_id}/servers/{other_server_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- PUT servers/{id} --------------------------------------------
        case("update_server_as_owner", "PUT", SERVER)
            .bearer_of(Owner)
            .json(r#"{"name":"web-renamed","alias":"frontend","ingestMode":"Ignore"}"#)
            .own_db(),
        case(
            "update_server_empty_alias_clears_it",
            "PUT",
            "/api/clusters/{cluster_id}/servers/{db_server_id}",
        )
        .bearer_of(ClusterAdmin)
        .json(r#"{"alias":""}"#)
        .own_db(),
        // VEZHA-169: an admin's name and alias are bounded (253 bytes) and cleaned like the text
        // an agent sends: cut, never rejected (over 300 characters each below)
        case(
            "update_server_oversized_name_and_alias_are_cut_to_253_bytes",
            "PUT",
            SERVER,
        )
        .bearer_of(Owner)
        .json(
            r#"{"name":"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn","alias":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .own_db(),
        case(
            "update_server_name_and_alias_lose_control_and_bidi_characters",
            "PUT",
            SERVER,
        )
        .bearer_of(Owner)
        .json("{\"name\":\"  web\u{202e}\\n-\\u00001\\t<b>x</b> \",\"alias\":\"\\u0000al\\nias\u{202e}\"}")
        .own_db(),
        case("update_server_empty_body_changes_nothing", "PUT", SERVER)
            .bearer_of(Owner)
            .json("{}")
            .own_db(),
        case("update_server_invalid_ingest_mode", "PUT", SERVER)
            .bearer_of(Owner)
            .json(r#"{"ingestMode":"Pause"}"#)
            .shared_db(),
        case("update_server_as_manager_is_denied", "PUT", SERVER)
            .bearer_of(Manager)
            .json(RENAME_SERVER)
            .shared_db(),
        case("update_server_as_outsider_is_denied", "PUT", SERVER)
            .bearer_of(Outsider)
            .json(RENAME_SERVER)
            .shared_db(),
        case(
            "update_server_unknown_is_not_found",
            "PUT",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Owner)
        .json(RENAME_SERVER)
        .shared_db(),
        // ---- PUT servers/{id}/pause --------------------------------------
        case("pause_server_as_owner", "PUT", PAUSE)
            .bearer_of(Owner)
            .json(PAUSE_ON)
            .own_db()
            .probe(
                "paused servers of cluster A",
                "SELECT count(*) FROM servers WHERE cluster_id = '{cluster_id}' AND platform_paused",
            ),
        case(
            "unpause_server_as_cluster_admin",
            "PUT",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/pause",
        )
        .bearer_of(ClusterAdmin)
        .json(r#"{"platformPaused":false}"#)
        .own_db()
        .probe(
            "paused servers of cluster A",
            "SELECT count(*) FROM servers WHERE cluster_id = '{cluster_id}' AND platform_paused",
        ),
        case("pause_server_as_manager_is_denied", "PUT", PAUSE)
            .bearer_of(Manager)
            .json(PAUSE_ON)
            .shared_db(),
        case(
            "pause_server_unknown_is_not_found",
            "PUT",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/pause",
        )
        .bearer_of(Owner)
        .json(PAUSE_ON)
        .shared_db(),
        // ---- DELETE servers/{id} -----------------------------------------
        case("delete_server_as_owner_cascades_to_its_dependents", "DELETE", SERVER)
            .bearer_of(Owner)
            .own_db()
            .probes(SERVER_DEPENDENTS),
        case(
            "delete_a_bare_server",
            "DELETE",
            "/api/clusters/{cluster_id}/servers/{db_server_id}",
        )
        .bearer_of(ClusterAdmin)
        .own_db()
        .probes(SERVER_DEPENDENTS),
        case(
            "delete_server_through_another_clusters_path_is_refused_like_an_unknown_server",
            "DELETE",
            "/api/clusters/{other_cluster_id}/servers/{db_server_id}",
        )
        .bearer_of(Owner)
        .own_db()
        .probes(SERVER_DEPENDENTS),
        case("delete_server_as_manager_is_denied", "DELETE", SERVER)
            .bearer_of(Manager)
            .shared_db()
            .probes(SERVER_DEPENDENTS),
        case(
            "delete_server_unknown_is_not_found",
            "DELETE",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Owner)
        .shared_db(),
    ]
}

fn otp_and_upgrade_cases() -> Vec<Case> {
    use Who::*;
    let join_otps = &[
        (
            "join OTPs of cluster A",
            "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
        ),
        (
            "join OTPs (unified otps table)",
            "SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
        ),
    ];
    let reconnect_otps = &[
        (
            "reconnect OTPs",
            "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}'",
        ),
        (
            "reconnect OTPs (unified otps table)",
            "SELECT count(*) FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'",
        ),
    ];
    let forwarded = |c: Case| {
        c.header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "app.vezha.test")
    };
    vec![
        case("generate_join_otp_as_owner", "POST", GENERATE_OTP)
            .bearer_of(Owner)
            .own_db()
            .probes(join_otps),
        case(
            "generate_join_otp_as_viewer_is_denied",
            "POST",
            GENERATE_OTP,
        )
        .bearer_of(Viewer)
        .own_db()
        .probes(join_otps),
        case(
            "generate_join_otp_as_outsider_is_denied",
            "POST",
            GENERATE_OTP,
        )
        .bearer_of(Outsider)
        .shared_db()
        .probes(join_otps),
        case(
            "generate_join_otp_unknown_cluster",
            "POST",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/servers/generate-otp",
        )
        .bearer_of(Owner)
        .shared_db(),
        case("generate_reconnect_otp_as_owner", "POST", RECONNECT_OTP)
            .bearer_of(Owner)
            .own_db()
            .probes(reconnect_otps),
        case(
            "generate_reconnect_otp_as_viewer_is_denied",
            "POST",
            RECONNECT_OTP,
        )
        .bearer_of(Viewer)
        .own_db()
        .probes(reconnect_otps),
        case(
            "generate_reconnect_otp_as_outsider_is_denied",
            "POST",
            RECONNECT_OTP,
        )
        .bearer_of(Outsider)
        .shared_db()
        .probes(reconnect_otps),
        case(
            "generate_reconnect_otp_unknown_server",
            "POST",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/reconnect-otp",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- upgrade ------------------------------------------------------
        forwarded(
            case("upgrade_agent_as_owner", "POST", UPGRADE)
                .bearer_of(Owner)
                .env(Env::AgentOnline)
                .shared_db()
                .needs_no_app_downloads(),
        ),
        // (VEZHA-225) Flipped: the download URL used to follow these headers.
        case(
            "upgrade_agent_download_url_ignores_the_request_host_headers",
            "POST",
            UPGRADE,
        )
        .bearer_of(Owner)
        .header("host", "attacker.example")
        .header("x-forwarded-host", "attacker.example:8443")
        .header("x-forwarded-proto", "http")
        .env(Env::AgentOnline)
        .shared_db()
        .needs_no_app_downloads(),
        case(
            "upgrade_agent_without_a_public_base_url_is_refused_whatever_the_headers_say",
            "POST",
            UPGRADE,
        )
        .bearer_of(Owner)
        .header("host", "attacker.example")
        .header("x-forwarded-host", "attacker.example:8443")
        .header("x-forwarded-proto", "http")
        .env(Env::AgentOnlineNoPublicBase)
        .shared_db()
        .needs_no_app_downloads(),
        case(
            "upgrade_agent_dev_flag_builds_the_url_from_the_request_headers",
            "POST",
            UPGRADE,
        )
        .bearer_of(Owner)
        .header("x-forwarded-host", "dev.vezha.test:8443")
        .header("x-forwarded-proto", "http")
        .env(Env::AgentOnlineDevHeaders)
        .shared_db()
        .needs_no_app_downloads(),
        case("upgrade_agent_not_connected", "POST", UPGRADE)
            .bearer_of(Owner)
            .env(Env::AgentOffline)
            .shared_db(),
        case("upgrade_agent_binary_not_installed", "POST", UPGRADE)
            .bearer_of(Owner)
            .shared_db()
            .needs_no_app_downloads(),
        case(
            "upgrade_agent_unsupported_os",
            "POST",
            "/api/clusters/{cluster_id}/servers/{db_server_id}/upgrade",
        )
        .bearer_of(Owner)
        .env(Env::AgentOffline)
        .shared_db(),
        case("upgrade_agent_as_manager_is_denied", "POST", UPGRADE)
            .bearer_of(Manager)
            .env(Env::AgentOnline)
            .shared_db(),
        case(
            "upgrade_agent_unknown_server",
            "POST",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/upgrade",
        )
        .bearer_of(Owner)
        .env(Env::AgentOnline)
        .shared_db(),
    ]
}

fn license_cases() -> Vec<Case> {
    use Who::*;
    let assignments = &[
        (
            "license assignments of server web",
            "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'",
        ),
        (
            "ACTIVE assignments of server web",
            "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL",
        ),
    ];
    vec![
        case("list_license_assignments_as_owner", "GET", ASSIGNMENTS)
            .bearer_of(Owner)
            .shared_db(),
        case("list_license_assignments_as_manager_is_denied", "GET", ASSIGNMENTS)
            .bearer_of(Manager)
            .shared_db(),
        case("list_license_assignments_as_outsider_is_denied", "GET", ASSIGNMENTS)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "list_license_assignments_unknown_server",
            "GET",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/license-assignments",
        )
        .bearer_of(Owner)
        .shared_db(),
        case("assign_license_as_owner", "POST", ASSIGNMENTS)
            .bearer_of(Owner)
            .json(ASSIGN_SPARE)
            .own_db()
            .probes(assignments),
        case("assign_a_licence_of_another_customer_is_denied", "POST", ASSIGNMENTS)
            .bearer_of(ClusterAdmin)
            .json(r#"{"licenseId":"{foreign_license_id}"}"#)
            .own_db()
            .probes(assignments),
        // A platform admin is not subject to the licence-ownership rule (VEZHA-73):
        // it passes the role check as an Owner-equivalent and may attach any licence.
        case(
            "assign_a_licence_of_another_customer_as_platform_admin_is_accepted",
            "POST",
            ASSIGNMENTS,
        )
        .bearer_of(Admin)
        .json(r#"{"licenseId":"{foreign_license_id}"}"#)
        .own_db()
        .probes(assignments),
        // An unknown licence id is answered like a foreign one (VEZHA-73), and the
        // server keeps its licence.
        case(
            "assign_unknown_license_is_denied_like_a_foreign_one",
            "POST",
            ASSIGNMENTS,
        )
        .bearer_of(Owner)
        .json(r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#)
        .own_db()
        .probes(assignments),
        // The platform admin is not asked whose licence it is, but the one statement of the
        // route inserts FROM the licence's row: an unknown id is the same 404 and the
        // server keeps its licence (VEZHA-67; it was a 500 after the current assignment
        // had been closed, ACTIVE 1 -> 0).
        case(
            "assign_unknown_license_as_platform_admin_is_not_found_and_keeps_the_current_one",
            "POST",
            ASSIGNMENTS,
        )
        .bearer_of(Admin)
        .json(r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#)
        .own_db()
        .probes(assignments),
        case("assign_license_invalid_id", "POST", ASSIGNMENTS)
            .bearer_of(Owner)
            .json(r#"{"licenseId":"not-a-uuid"}"#)
            .shared_db()
            .probes(assignments),
        case("assign_license_as_manager_is_denied", "POST", ASSIGNMENTS)
            .bearer_of(Manager)
            .json(ASSIGN_SPARE)
            .shared_db()
            .probes(assignments),
        case("license_log_as_owner_is_empty_without_the_table", "GET", LICENSE_LOG)
            .bearer_of(Owner)
            .shared_db(),
        case(
            "license_log_with_a_date_range",
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/license-log?from=2026-01-01&to=2026-01-31",
        )
        .bearer_of(Owner)
        .shared_db(),
        case("license_log_as_manager_is_denied", "GET", LICENSE_LOG)
            .bearer_of(Manager)
            .shared_db(),
    ]
}

fn read_model_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- stats -------------------------------------------------------
        case("stats_as_viewer", "GET", STATS)
            .bearer_of(Viewer)
            .shared_db(),
        case(
            "stats_counts_servers_online_from_the_metrics_database",
            "GET",
            STATS,
        )
        .bearer_of(Viewer)
        .env(Env::Metrics)
        .shared_db(),
        case("stats_as_outsider_is_denied", "GET", STATS)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "stats_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/stats",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- audit -------------------------------------------------------
        case("audit_as_viewer_is_denied", "GET", AUDIT)
            .bearer_of(Viewer)
            .shared_db(),
        case("audit_as_manager_is_denied", "GET", AUDIT)
            .bearer_of(Manager)
            .shared_db(),
        case("audit_as_cluster_admin", "GET", AUDIT)
            .bearer_of(ClusterAdmin)
            .shared_db(),
        case("audit_as_platform_admin", "GET", AUDIT)
            .bearer_of(Admin)
            .shared_db(),
        case(
            "audit_second_page_of_one",
            "GET",
            "/api/clusters/{cluster_id}/audit?page=2&pageSize=1",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "audit_page_size_zero_is_clamped_to_one",
            "GET",
            "/api/clusters/{cluster_id}/audit?pageSize=0",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "audit_from_filter_after_every_row",
            "GET",
            "/api/clusters/{cluster_id}/audit?from=2099-01-01T00:00:00Z",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "audit_invalid_from",
            "GET",
            "/api/clusters/{cluster_id}/audit?from=yesterday",
        )
        .bearer_of(Owner)
        .shared_db(),
        case("audit_as_outsider_is_denied", "GET", AUDIT)
            .bearer_of(Outsider)
            .shared_db(),
        case(
            "audit_unknown_cluster",
            "GET",
            "/api/clusters/00000000-0000-4000-8000-00000000dead/audit",
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- metrics (no metrics database) -------------------------------
        case(
            "metrics_range_without_a_metrics_database",
            "GET",
            METRICS_RANGE,
        )
        .bearer_of(Owner)
        .shared_db(),
        case("metrics_range_with_samples", "GET", METRICS_RANGE)
            .bearer_of(Owner)
            .env(Env::Metrics)
            .shared_db(),
        case("metrics_range_as_viewer_is_denied", "GET", METRICS_RANGE)
            .bearer_of(Viewer)
            .shared_db(),
        case(
            "historical_metrics_without_a_metrics_database",
            "GET",
            HISTORICAL,
        )
        .bearer_of(Owner)
        .shared_db(),
        case("historical_metrics_five_minute_buckets", "GET", HISTORICAL)
            .bearer_of(Owner)
            .env(Env::Metrics)
            .shared_db(),
        case(
            "historical_metrics_one_minute_buckets",
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics?intervalMinutes=1",
        )
        .bearer_of(Owner)
        .env(Env::Metrics)
        .shared_db(),
        case(
            "historical_metrics_interval_is_clamped_to_sixty",
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics?intervalMinutes=500",
        )
        .bearer_of(Owner)
        .env(Env::Metrics)
        .shared_db(),
        case(
            "historical_metrics_invalid_from",
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics?from=yesterday",
        )
        .bearer_of(Owner)
        .env(Env::Metrics)
        .shared_db(),
        case("historical_metrics_as_manager_is_denied", "GET", HISTORICAL)
            .bearer_of(Manager)
            .shared_db(),
    ]
}

// ---------------------------------------------------------------------------
// The matrices
// ---------------------------------------------------------------------------

fn matrices() -> Vec<Matrix> {
    let mut sweep_anonymous = matrix("memory_anonymous_every_route", ANONYMOUS_ONLY, Db::None);
    let mut sweep_user = matrix("memory_plain_user_every_route", MEMORY_USER_ONLY, Db::None);
    for (method, path, body) in ALL_ROUTES {
        match body {
            Some(body) => {
                sweep_anonymous = sweep_anonymous.route_with(method, path, body);
                sweep_user = sweep_user.route_with(method, path, body);
            }
            None => {
                sweep_anonymous = sweep_anonymous.route(method, path);
                sweep_user = sweep_user.route(method, path);
            }
        }
    }
    let mut all = vec![sweep_anonymous, sweep_user];
    all.extend(read_matrices());
    all.extend(write_matrices());
    all
}

/// One shared database per matrix: the routes only read.
fn read_matrix(name: &'static str, path: &'static str) -> Matrix {
    matrix(name, DB_ACTORS, Db::Shared).route("GET", path)
}

fn read_matrices() -> Vec<Matrix> {
    vec![
        read_matrix("get_clusters", CLUSTERS),
        read_matrix("get_cluster", CLUSTER),
        read_matrix("get_my_role", MY_ROLE),
        read_matrix("get_stats", STATS),
        read_matrix("get_audit", AUDIT),
        read_matrix("get_members", MEMBERS),
        read_matrix("get_invitations", INVITATIONS),
        read_matrix("get_servers", SERVERS),
        read_matrix("get_server", SERVER),
        read_matrix("get_license_assignments", ASSIGNMENTS),
        read_matrix("get_license_log", LICENSE_LOG),
        read_matrix("get_metrics_range", METRICS_RANGE).env(Env::Metrics),
        read_matrix("get_historical_metrics", HISTORICAL).env(Env::Metrics),
    ]
}

/// Own database per cell: the routes write, and the row shows which cells did.
fn write_matrix(
    name: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
) -> Matrix {
    let m = matrix(name, DB_ACTORS, Db::Own);
    match body {
        Some(body) => m.route_with(method, path, body),
        None => m.route(method, path),
    }
}

/// One member route against the four ranks of target (see [`MEMBER_BY_RANK`]),
/// every cell on its own database; the probes show what a cell changed.
fn rank_matrix(name: &'static str, method: &'static str, body: Option<&'static str>) -> Matrix {
    let mut m = matrix(name, RANK_ACTORS, Db::Own);
    for path in MEMBER_BY_RANK {
        m = match body {
            Some(body) => m.route_with(method, path, body),
            None => m.route(method, path),
        };
        m = if method == "PUT" {
            m.probe(
                "Manager members of cluster A",
                "SELECT count(*) FROM cluster_members WHERE cluster_id = '{cluster_id}' AND role = 'Manager'",
            )
        } else {
            m.probe(P_MEMBERS_A.0, P_MEMBERS_A.1)
        };
    }
    m
}

fn with_probes(mut m: Matrix, probes: &[(&'static str, &'static str)]) -> Matrix {
    for (label, sql) in probes {
        m = m.probe(label, sql);
    }
    m
}

fn write_matrices() -> Vec<Matrix> {
    vec![
        with_probes(
            write_matrix("post_cluster", "POST", CLUSTERS, Some(NEW_CLUSTER)),
            &[P_CLUSTERS],
        ),
        with_probes(
            write_matrix("put_cluster", "PUT", CLUSTER, Some(RENAME)),
            &[(
                "clusters named Renamed",
                "SELECT count(*) FROM clusters WHERE name = 'Renamed'",
            )],
        ),
        with_probes(
            write_matrix(
                "delete_cluster",
                "DELETE",
                "/api/clusters/{empty_cluster_id}",
                None,
            ),
            &[P_CLUSTERS],
        ),
        with_probes(
            write_matrix("post_member", "POST", MEMBERS, Some(ADD_VIEWER)),
            &[P_MEMBERS_A],
        ),
        with_probes(
            write_matrix("put_member", "PUT", MEMBER, Some(ROLE_MANAGER)),
            &[(
                "Manager members of cluster A",
                "SELECT count(*) FROM cluster_members WHERE cluster_id = '{cluster_id}' AND role = 'Manager'",
            )],
        ),
        with_probes(
            write_matrix("delete_member", "DELETE", MEMBER, None),
            &[P_MEMBERS_A],
        ),
        // (VEZHA-78 F8) the rank of the caller against the rank of the target
        rank_matrix("put_member_by_target_rank", "PUT", Some(ROLE_MANAGER)),
        rank_matrix("delete_member_by_target_rank", "DELETE", None),
        with_probes(
            write_matrix("put_invitation", "PUT", INVITATION, Some(ROLE_MANAGER)),
            &[(
                "Manager invitations of cluster A",
                "SELECT count(*) FROM cluster_invitations WHERE cluster_id = '{cluster_id}' AND role = 'Manager'",
            )],
        ),
        with_probes(
            write_matrix("delete_invitation", "DELETE", INVITATION, None),
            &[P_INVITATIONS_A],
        ),
        with_probes(
            write_matrix("put_server", "PUT", SERVER, Some(RENAME_SERVER)),
            &[(
                "servers named web-renamed",
                "SELECT count(*) FROM servers WHERE name = 'web-renamed'",
            )],
        ),
        with_probes(
            write_matrix("put_server_pause", "PUT", PAUSE, Some(PAUSE_ON)),
            &[(
                "paused servers of cluster A",
                "SELECT count(*) FROM servers WHERE cluster_id = '{cluster_id}' AND platform_paused",
            )],
        ),
        with_probes(
            write_matrix("delete_server", "DELETE", SERVER, None),
            &[P_SERVERS_A, SERVER_DEPENDENTS[1], SERVER_DEPENDENTS[6]],
        ),
        with_probes(
            write_matrix("post_generate_otp", "POST", GENERATE_OTP, None),
            &[(
                "seeded join OTP rows (the call replaces the seeded code)",
                "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{cluster_id}' AND otp = '222222'",
            )],
        ),
        with_probes(
            write_matrix("post_reconnect_otp", "POST", RECONNECT_OTP, None),
            &[(
                "seeded reconnect OTP still stored",
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}' AND otp = '111111'",
            )],
        ),
        write_matrix("post_upgrade", "POST", UPGRADE, None).env(Env::AgentOnline),
        with_probes(
            write_matrix(
                "post_license_assignment",
                "POST",
                ASSIGNMENTS,
                Some(ASSIGN_SPARE),
            ),
            &[(
                "license assignments of server web",
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'",
            )],
        ),
        // The same route with a licence of ANOTHER customer (VEZHA-73): which role
        // is refused for the role, which for the licence, and who is exempt.
        with_probes(
            write_matrix(
                "post_license_assignment_of_another_customer",
                "POST",
                ASSIGNMENTS,
                Some(r#"{"licenseId":"{foreign_license_id}"}"#),
            ),
            &[
                (
                    "license assignments of server web",
                    "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'",
                ),
                (
                    "ACTIVE assignments of server web",
                    "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL",
                ),
            ],
        ),
    ]
}

// ---------------------------------------------------------------------------
// Behaviour that a snapshot cannot express (database tier, each on its own
// fixture database)
// ---------------------------------------------------------------------------

// `call` and `scalar` are shared helpers of the runner (VEZHA-47).

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_otp_is_a_fresh_twelve_character_code_stored_in_both_tables_for_ten_minutes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for _ in 0..2 {
        let response = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, None).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let body = response.json();
        let otp = body["otp"].as_str().expect("otp").to_string();
        assert_eq!(otp.len(), 12, "{otp}");
        assert!(crate::enrolment_code::is_new_format(&otp), "{otp}");
        assert_ne!(otp, "222222", "the seeded code is replaced");
        let stored = scalar(
            &built,
            "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
        )
        .await;
        let unified = scalar(
            &built,
            "SELECT otp FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
        )
        .await;
        assert_eq!(
            (stored.as_str(), unified.as_str()),
            (otp.as_str(), otp.as_str())
        );
        let minutes_left = crate::datetime::seconds_between(
            crate::datetime::parse_rfc3339(body["expiresAt"].as_str().unwrap())
                .expect("expiresAt is RFC 3339"),
            crate::datetime::now(),
        );
        assert!((9 * 60..=10 * 60).contains(&minutes_left), "{minutes_left}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_otp_replaces_the_stored_code_in_both_tables() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let response = call(&built, Some(Who::Owner), "POST", RECONNECT_OTP, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let otp = response.json()["otp"].as_str().unwrap().to_string();
    assert_ne!(otp, "111111");
    assert_eq!(
        scalar(
            &built,
            "SELECT otp FROM server_reconnect_otps WHERE server_id = '{server_id}'"
        )
        .await,
        otp
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT otp FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'"
        )
        .await,
        otp
    );
}

// --- the unified `otps` row of a join / reconnect mint (VEZHA-229) -----------------------------
//
// Enrolment reads the legacy tables (`cluster_join_otps`, `server_reconnect_otps`); the unified
// `otps` row the two mint routes also write is read only by the start-up hydration of the
// in-memory map, which nothing consults for these two types. The write was `let _ =`: when it
// failed, the legacy row was fresh, the unified one stale and nothing said so. The routes keep the
// write (the hydration reads it, and the characterization snapshots pin the rows) and log a failure.

const MAIN_SOURCE: &str = include_str!("main.rs");

/// The production part of `main.rs` (what lies before its inline test module).
fn main_production_source() -> &'static str {
    let end = MAIN_SOURCE
        .find("\nmod tests {")
        .expect("main.rs ends with its inline test module");
    &MAIN_SOURCE[..end]
}

/// The source of the async fn `name` up to the next fn `next` of `main.rs`.
fn handler_source_until(name: &str, next: &str) -> &'static str {
    let source = main_production_source();
    let start = source
        .find(&format!("async fn {name}("))
        .unwrap_or_else(|| panic!("{name} exists"));
    let end = source[start..]
        .find(&format!("async fn {next}("))
        .unwrap_or_else(|| panic!("{next} follows {name}"))
        + start;
    &source[start..end]
}

/// The two mint routes do not drop the result of the unified `otps` statement: it is consumed by an
/// `if let Err(e)` that logs the error (the whole chain: `%e`) and the subject, and nothing
/// that is a code. A statement that is `let _ =`-ed away is the defect of VEZHA-229.
#[test]
fn the_unified_otps_row_of_a_join_or_reconnect_mint_is_logged_when_it_fails_and_never_swallowed() {
    for (name, next, subject) in [
        ("generate_join_otp", "generate_reconnect_otp", "cluster_id"),
        ("generate_reconnect_otp", "create_alert_rule", "server_id"),
    ] {
        let source = handler_source_until(name, next);
        assert!(
            !source.contains("let _ ="),
            "{name} drops a result with `let _ =`"
        );
        assert_eq!(
            source.matches("INTO otps").count(),
            1,
            "{name} writes the unified row once"
        );
        let at = source.find("INTO otps").unwrap();
        let guard = source[..at]
            .rfind("if let Err(")
            .unwrap_or_else(|| panic!("{name}: the unified write is not inside an `if let Err(`"));
        assert!(
            !source[guard..at].contains(';'),
            "{name}: something else lies between the `if let Err(` and the unified statement"
        );
        let tail = &source[at..];
        let warn_at = tail
            .find("warn!(")
            .unwrap_or_else(|| panic!("{name}: the failure is not logged at warn"));
        let warn = &tail[warn_at..warn_at + tail[warn_at..].find(");").expect("end of the warn")];
        let (open, close) = (warn.find('"').unwrap(), warn.rfind('"').unwrap());
        let arguments = format!("{}{}", &warn[..open], &warn[close + 1..]);
        assert!(
            arguments.contains("%error_chain(&e)"),
            "{name}: the whole error chain is logged (a bare `%e` is only `db error`): {warn}"
        );
        assert!(
            arguments.contains(&format!("%{subject}")),
            "{name}: the subject is logged: {warn}"
        );
        assert!(
            !arguments.contains("otp"),
            "{name}: the warning names a code field: {warn}"
        );
        assert!(
            !arguments.contains("expires_at"),
            "{name}: the warning names the expiry: {warn}"
        );
    }
}

/// The text a warning gets for a database error: every cause of the chain in order, so the server's
/// message reaches the log (the `Display` of the driver's error alone is `db error`).
#[test]
fn the_error_chain_of_a_warning_names_every_cause_in_order() {
    #[derive(Debug)]
    struct Link(&'static str, Option<Box<Link>>);
    impl std::fmt::Display for Link {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Link {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|cause| cause as _)
        }
    }
    let chain = Link(
        "db error",
        Some(Box::new(Link(
            "ERROR: refused",
            Some(Box::new(Link("deepest", None))),
        ))),
    );
    assert_eq!(
        crate::error_chain(&chain),
        "db error: ERROR: refused: deepest"
    );
    assert_eq!(crate::error_chain(&Link("alone", None)), "alone");
    // one line whatever a cause says: a line break would split (or forge) a log line (VEZHA-229 TL)
    let broken = Link(
        "db error",
        Some(Box::new(Link("first\nWARN forged line\r\nsecond", None))),
    );
    assert_eq!(
        crate::error_chain(&broken),
        "db error: first WARN forged line  second"
    );
}

const GRPC_MODES_SOURCE: &str = include_str!("grpc_modes.rs");

/// The log sites of a `tokio_postgres` error (VEZHA-229 TL): none prints the error's `Debug` form
/// (`?err`), which carries the DETAIL of a constraint failure (the failing row, a one-time code
/// included); each goes through `error_chain`, and `error_chain` itself never reads the detail, the
/// hint or the context. A new log site of a database error belongs in this list.
#[test]
fn the_log_sites_of_a_database_error_use_error_chain_and_never_the_debug_form() {
    let main = main_production_source();
    // the whole file: `grpc_modes.rs` has `#[cfg(test)]` items before its production log sites, and
    // each site is found by its message, the first occurrence of which is the production one
    let grpc = GRPC_MODES_SOURCE;
    // the connection task of every database connection lives in `pg_pool.rs` since VEZHA-33 S1
    let pool = include_str!("pg_pool.rs");
    let sites: [(&str, &str); 8] = [
        (main, "\"db error looking up server\""),
        (main, "\"cluster membership lookup failed\""),
        (
            main,
            "\"account status lookup failed; refusing the request\"",
        ),
        (pool, "\"postgres connection task ended with error\""),
        (grpc, "\"persist identity secret\""),
        (grpc, "\"grpc database operation failed\""),
        (grpc, "\"ensure_ca_credentials failed\""),
        (
            main,
            "fn db_error(message: &str, err: tokio_postgres::Error) -> ApiError {",
        ),
    ];
    for (source, message) in sites {
        let at = source
            .find(message)
            .unwrap_or_else(|| panic!("the log site {message} is gone"));
        // a log call: from its `error!(`/`warn!(` to its message; `db_error`: its whole body
        let call = if message.starts_with("fn ") {
            &source[at..at + source[at..].find("\n}\n").expect("end of the function")]
        } else {
            &source[source[..at].rfind("!(").expect("a macro call")..at]
        };
        assert!(
            call.contains("error_chain("),
            "{message} does not log through error_chain: {call}"
        );
        assert!(
            !call.contains("?err") && !call.contains("?e,"),
            "{message} logs the Debug form of a database error: {call}"
        );
    }
    let chain_start = main.find("fn error_chain(").expect("error_chain exists");
    let chain_end = chain_start
        + main[chain_start..]
            .find("\n}\n")
            .expect("end of error_chain");
    let chain = &main[chain_start..chain_end];
    for field in [
        ".detail(", ".hint(", ".where_(", ".column(", ".table(", ".schema(",
    ] {
        assert!(
            !chain.contains(field),
            "error_chain reads {field}: the detail of a database error is not for a log"
        );
    }
}

/// No `INSERT INTO otps` of the production code has its result dropped, and a new writer of the
/// table has to be looked at here (today: the join mint, the reconnect mint, the channel
/// verification mail).
#[test]
fn every_insert_into_otps_in_production_code_has_its_result_handled() {
    let source = main_production_source();
    let writers: Vec<usize> = source
        .match_indices("INTO otps")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        writers.len(),
        3,
        "the writers of `otps` changed: the join mint, the reconnect mint, the channel code"
    );
    for at in writers {
        let before = &source[at.saturating_sub(100)..at];
        assert!(
            !before.contains("let _ ="),
            "an `INSERT INTO otps` has its result dropped: ...{before}"
        );
    }
}

/// The warnings logged so far that name `subject`.
fn warnings_naming(subject: &str) -> Vec<String> {
    crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(subject))
        .map(str::to_string)
        .collect()
}

/// A trigger that refuses every insert and update of a join or reconnect row of `otps`: the
/// legacy tables (what enrolment reads) are not touched, so only the unified statement fails.
const REFUSE_UNIFIED_OTP_ROWS: &str = "\
    CREATE FUNCTION refuse_unified_otp() RETURNS trigger LANGUAGE plpgsql AS $$ \
    BEGIN RAISE EXCEPTION 'unified otps row refused by the test'; END $$; \
    CREATE TRIGGER refuse_unified_otp BEFORE INSERT OR UPDATE ON otps FOR EACH ROW \
    WHEN (NEW.otp_type IN ('cluster_join', 'server_reconnect')) EXECUTE FUNCTION refuse_unified_otp()";

/// One mint route whose unified `otps` statement fails: the mint still answers 200 with the code the
/// legacy row holds and enrolment accepts, the failure is ONE warning that names the subject and the
/// database's own message and never a code, and once the table works again nothing more is logged.
async fn a_failing_unified_row_is_logged_and_the_mint_goes_on(join: bool) {
    assert_clean_environment();
    crate::enrolment_otp_tests::capture_warnings();
    let (path, legacy, unified, subject_sql) = if join {
        (
            GENERATE_OTP,
            "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
            "SELECT otp FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
            "SELECT '{cluster_id}'::text",
        )
    } else {
        (
            RECONNECT_OTP,
            "SELECT otp FROM server_reconnect_otps WHERE server_id = '{server_id}'",
            "SELECT otp FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'",
            "SELECT '{server_id}'::text",
        )
    };
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let subject = scalar(&built, subject_sql).await;
    let subject_id: uuid::Uuid = subject.parse().expect("the subject is a UUID");
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "unified-otp-probe",
    )
    .await
    .expect("connect the probe");
    let mint = || async {
        let response = call(&built, Some(Who::Owner), "POST", path, None).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let body = response.json();
        assert!(body["expiresAt"].is_string(), "{body}");
        body["otp"].as_str().expect("otp").to_string()
    };

    // a healthy mint writes both rows and logs nothing
    let first = mint().await;
    assert_eq!(scalar(&built, legacy).await, first);
    assert_eq!(scalar(&built, unified).await, first);
    assert_eq!(warnings_naming(&subject), Vec::<String>::new());

    // the unified statement fails: the mint still works, and says so once
    probe
        .batch_execute(REFUSE_UNIFIED_OTP_ROWS)
        .await
        .expect("install the refusing trigger");
    let second = mint().await;
    assert_ne!(second, first);
    assert_eq!(
        scalar(&built, legacy).await,
        second,
        "the legacy row, which enrolment reads, holds the new code"
    );
    assert_eq!(
        scalar(&built, unified).await,
        first,
        "the unified row is the stale one: that is what the warning is about"
    );
    let lines = warnings_naming(&subject);
    assert_eq!(lines.len(), 1, "exactly one warning: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains("unified otps row refused by the test"),
        "the database's own message is in the warning: {line}"
    );
    let without_subject = line.replace(&subject, "<subject>");
    for code in [first.as_str(), second.as_str()] {
        assert!(
            !without_subject.contains(code),
            "the code {code} was logged: {line}"
        );
    }

    // enrolment reads the legacy row: the new code works, the replaced one does not
    let check = |code: String| {
        let probe = &probe;
        async move {
            if join {
                crate::grpc_modes::validate_join_otp(
                    probe,
                    subject_id,
                    &code,
                    crate::datetime::now(),
                    60,
                )
                .await
            } else {
                crate::grpc_modes::validate_reconnect_otp(
                    probe,
                    subject_id,
                    &code,
                    crate::datetime::now(),
                    60,
                )
                .await
            }
        }
    };
    assert!(!check(first.clone()).await.expect("check the old code"));
    assert!(check(second.clone()).await.expect("check the new code"));

    // the table works again: both rows agree again and nothing more is logged
    probe
        .batch_execute("DROP TRIGGER refuse_unified_otp ON otps")
        .await
        .expect("remove the refusing trigger");
    let third = mint().await;
    assert_eq!(scalar(&built, legacy).await, third);
    assert_eq!(scalar(&built, unified).await, third);
    assert_eq!(warnings_naming(&subject), lines, "nothing more is logged");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_otp_whose_unified_row_fails_is_still_minted_and_the_failure_is_logged_without_the_code()
 {
    a_failing_unified_row_is_logged_and_the_mint_goes_on(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_otp_whose_unified_row_fails_is_still_minted_and_the_failure_is_logged_without_the_code()
 {
    a_failing_unified_row_is_logged_and_the_mint_goes_on(false).await;
}

// --- QA of VEZHA-229: constraint detail, the legacy row, a lost connection, a burst -------------

/// A mint route with its database: the world the QA tests below share.
struct UnifiedOtpWorld {
    built: Built,
    probe: tokio_postgres::Client,
    join: bool,
    path: &'static str,
    subject: String,
    subject_id: uuid::Uuid,
    legacy_sql: &'static str,
    unified_sql: &'static str,
    legacy_table: &'static str,
}

impl UnifiedOtpWorld {
    async fn create(join: bool) -> Self {
        assert_clean_environment();
        crate::enrolment_otp_tests::capture_warnings();
        let (path, legacy_sql, unified_sql, subject_sql, legacy_table) = if join {
            (
                GENERATE_OTP,
                "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
                "SELECT otp FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
                "SELECT '{cluster_id}'::text",
                "cluster_join_otps",
            )
        } else {
            (
                RECONNECT_OTP,
                "SELECT otp FROM server_reconnect_otps WHERE server_id = '{server_id}'",
                "SELECT otp FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'",
                "SELECT '{server_id}'::text",
                "server_reconnect_otps",
            )
        };
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let subject = scalar(&built, subject_sql).await;
        let subject_id: uuid::Uuid = subject.parse().expect("the subject is a UUID");
        let probe = crate::connect_postgres(
            built.app.db.as_ref().expect("a database").url(),
            "unified-otp-qa-probe",
        )
        .await
        .expect("connect the probe");
        UnifiedOtpWorld {
            built,
            probe,
            join,
            path,
            subject,
            subject_id,
            legacy_sql,
            unified_sql,
            legacy_table,
        }
    }

    async fn mint_response(&self) -> super::http_harness::HttpResponse {
        call(&self.built, Some(Who::Owner), "POST", self.path, None).await
    }

    async fn mint(&self) -> String {
        let response = self.mint_response().await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        response.json()["otp"].as_str().expect("otp").to_string()
    }

    async fn legacy(&self) -> String {
        scalar(&self.built, self.legacy_sql).await
    }

    async fn unified(&self) -> String {
        scalar(&self.built, self.unified_sql).await
    }

    /// The warnings and errors logged so far that name this world's subject, with the subject masked
    /// so that a code can be searched for in them.
    fn lines(&self) -> Vec<String> {
        warnings_naming(&self.subject)
    }

    fn masked(&self, line: &str) -> String {
        line.replace(&self.subject, "<subject>")
    }

    async fn enrolment_accepts(&self, code: &str) -> bool {
        if self.join {
            crate::grpc_modes::validate_join_otp(
                &self.probe,
                self.subject_id,
                code,
                crate::datetime::now(),
                60,
            )
            .await
        } else {
            crate::grpc_modes::validate_reconnect_otp(
                &self.probe,
                self.subject_id,
                code,
                crate::datetime::now(),
                60,
            )
            .await
        }
        .expect("check the code")
    }
}

/// The premise of the detail-leak check, on a real driver error: the database puts the failing key
/// into the DETAIL of a unique violation, and `error_chain` (the `Display` chain the two warnings
/// print) never carries it, while the `Debug` of the same error (what `db_error` logs for the legacy
/// statements) does. If a driver update ever started printing the detail in `Display`, this fails.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_error_chain_of_a_real_unique_violation_never_prints_the_key_in_its_detail() {
    let world = UnifiedOtpWorld::create(true).await;
    world
        .probe
        .batch_execute("CREATE TEMP TABLE qa229_codes (otp TEXT PRIMARY KEY)")
        .await
        .expect("create the scratch table");
    world
        .probe
        .execute("INSERT INTO qa229_codes (otp) VALUES ($1)", &[&"424242"])
        .await
        .expect("first insert");
    let err = world
        .probe
        .execute("INSERT INTO qa229_codes (otp) VALUES ($1)", &[&"424242"])
        .await
        .expect_err("the second insert violates the primary key");
    let detail = err
        .as_db_error()
        .and_then(|db| db.detail())
        .expect("a unique violation carries a detail");
    assert!(
        detail.contains("424242"),
        "premise: the database's detail names the key: {detail}"
    );
    assert!(
        format!("{err:?}").contains("424242"),
        "premise: the Debug form of the error carries the detail"
    );
    let chain = crate::error_chain(&err);
    assert!(
        chain.contains("duplicate key value violates unique constraint"),
        "the server's message is in the chain: {chain}"
    );
    // the diagnostic value that is safe is kept (VEZHA-229 TL): the SQLSTATE and the constraint name
    assert!(
        chain.contains("SQLSTATE 23505") && chain.contains("constraint qa229_codes_pkey"),
        "the SQLSTATE and the constraint name are in the chain: {chain}"
    );
    assert!(!chain.contains('\n'), "one line: {chain}");
    assert!(
        !chain.contains("424242") && !chain.contains("already exists"),
        "the chain must not carry the detail: {chain}"
    );
}

/// A REAL constraint failure on the column that holds the code: a CHECK constraint the unified row of
/// a join or reconnect code violates. The database's DETAIL of that failure is `Failing row contains
/// (<type>, <subject>, <the code>, ...)`; the warning must name the constraint and the subject and
/// still not the code.
async fn a_check_constraint_failure_of_the_unified_row_never_logs_the_code(join: bool) {
    let world = UnifiedOtpWorld::create(join).await;
    let first = world.mint().await;
    assert_eq!(world.unified().await, first);
    world
        .probe
        .batch_execute(
            "ALTER TABLE otps ADD CONSTRAINT qa229_no_codes \
             CHECK (otp_type NOT IN ('cluster_join', 'server_reconnect') OR otp = 'never') NOT VALID",
        )
        .await
        .expect("add the constraint");
    // the premise: the same failure, hand-made with a known value, carries the value in its detail
    let err = world
        .probe
        .execute(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) \
             VALUES ('cluster_join', $1, '987654', now())",
            &[&uuid::Uuid::new_v4()],
        )
        .await
        .expect_err("the constraint refuses a code");
    assert!(
        err.as_db_error()
            .and_then(|db| db.detail())
            .is_some_and(|detail| detail.contains("987654")),
        "premise: the detail of the failure carries the failing row: {err:?}"
    );
    let second = world.mint().await;
    assert_ne!(second, first);
    assert_eq!(world.legacy().await, second);
    assert_eq!(world.unified().await, first, "the unified row stayed stale");
    let lines = world.lines();
    assert_eq!(lines.len(), 1, "exactly one warning: {lines:?}");
    let line = world.masked(&lines[0]);
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains("qa229_no_codes"),
        "the constraint is named: {line}"
    );
    assert!(
        !line.contains("Failing row"),
        "the detail is logged: {line}"
    );
    for code in [first.as_str(), second.as_str()] {
        assert!(!line.contains(code), "the code {code} was logged: {line}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_check_constraint_failure_of_the_unified_row_of_a_join_otp_never_logs_the_code() {
    a_check_constraint_failure_of_the_unified_row_never_logs_the_code(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_check_constraint_failure_of_the_unified_row_of_a_reconnect_otp_never_logs_the_code() {
    a_check_constraint_failure_of_the_unified_row_never_logs_the_code(false).await;
}

/// The LEGACY row is the real mint: when its statement fails the mint is refused (500, a body that
/// names no code and no database message), the unified statement is never tried (the unified row
/// stays what it was), the previous code still enrols, and no warning about the unified row is logged.
async fn a_failing_legacy_row_refuses_the_mint_and_leaves_the_unified_row_alone(join: bool) {
    let world = UnifiedOtpWorld::create(join).await;
    let first = world.mint().await;
    world
        .probe
        .batch_execute(&format!(
            "CREATE FUNCTION refuse_legacy_otp() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'legacy otp row refused by the test'; END $$; \
             CREATE TRIGGER refuse_legacy_otp BEFORE INSERT OR UPDATE ON {} \
             FOR EACH ROW EXECUTE FUNCTION refuse_legacy_otp()",
            world.legacy_table
        ))
        .await
        .expect("install the refusing trigger");
    let response = world.mint_response().await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        response.text()
    );
    assert!(
        !response.text().contains("refused by the test") && !response.text().contains(&first),
        "the body leaks: {}",
        response.text()
    );
    assert_eq!(world.legacy().await, first, "the legacy row is untouched");
    assert_eq!(world.unified().await, first, "the unified row is untouched");
    assert!(
        world
            .lines()
            .iter()
            .all(|line| !line.contains("unified otps row")),
        "no unified-row warning for a failed legacy mint: {:?}",
        world.lines()
    );
    world
        .probe
        .batch_execute(&format!(
            "DROP TRIGGER refuse_legacy_otp ON {}",
            world.legacy_table
        ))
        .await
        .expect("remove the trigger");
    assert!(
        world.enrolment_accepts(&first).await,
        "the code of the last successful mint still enrols"
    );
    let third = world.mint().await;
    assert_eq!(world.legacy().await, third);
    assert_eq!(world.unified().await, third);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_legacy_row_of_a_join_otp_refuses_the_mint_and_leaves_the_unified_row_alone() {
    a_failing_legacy_row_refuses_the_mint_and_leaves_the_unified_row_alone(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_legacy_row_of_a_reconnect_otp_refuses_the_mint_and_leaves_the_unified_row_alone()
{
    a_failing_legacy_row_refuses_the_mint_and_leaves_the_unified_row_alone(false).await;
}

/// QA's defect 2, fixed by the TL (VEZHA-229): the failing LEGACY statement is the real mint and goes
/// through `db_error`, which used to log the `Debug` form of the database error. A CHECK constraint
/// on the legacy table fails the update of the existing row with `DETAIL: Failing row contains
/// (<subject>, <the new code>, ...)`. The answer is the fixed 500 of VEZHA-182 (no constraint name,
/// no database text, no code) and the log line names the message, the SQLSTATE and the constraint
/// and carries neither the failing row (which holds the subject, hence none here) nor a code.
async fn a_check_failure_of_the_legacy_row_is_logged_without_the_failing_row(join: bool) {
    let world = UnifiedOtpWorld::create(join).await;
    let first = world.mint().await;
    let (constraint, fixed) = if join {
        ("tl229_legacy_join", "failed to persist cluster join OTP")
    } else {
        ("tl229_legacy_reconnect", "failed to persist reconnect OTP")
    };
    world
        .probe
        .batch_execute(&format!(
            "ALTER TABLE {} ADD CONSTRAINT {constraint} CHECK (otp = 'never') NOT VALID",
            world.legacy_table
        ))
        .await
        .expect("add the constraint");
    // the premise: the same failure carries the failing row, with the subject, in its detail
    let premise = world
        .probe
        .batch_execute(&format!(
            "UPDATE {} SET otp = '987654' WHERE {} = '{}'",
            world.legacy_table,
            if join { "cluster_id" } else { "server_id" },
            world.subject
        ))
        .await
        .expect_err("the constraint refuses an update");
    assert!(
        premise
            .as_db_error()
            .and_then(|db| db.detail())
            .is_some_and(|detail| detail.contains(&world.subject) && detail.contains("987654")),
        "premise: the detail of the failure carries the failing row: {premise:?}"
    );
    let response = world.mint_response().await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        response.text()
    );
    let body = response.text();
    assert!(body.contains(fixed), "the fixed text of the answer: {body}");
    for hidden in [constraint, "violates", "Failing row", first.as_str()] {
        assert!(!body.contains(hidden), "the body leaks `{hidden}`: {body}");
    }
    assert_eq!(world.legacy().await, first, "the legacy row is untouched");
    let mine: Vec<String> = crate::enrolment_otp_tests::capture_warnings()
        .text()
        .lines()
        .filter(|line| line.contains(constraint))
        .map(str::to_string)
        .collect();
    assert_eq!(
        mine.len(),
        1,
        "one error line names the constraint: {mine:?}"
    );
    let line = &mine[0];
    assert!(line.contains(fixed), "the message of the call site: {line}");
    assert!(
        line.contains("SQLSTATE 23514") && line.contains("violates check constraint"),
        "the diagnostic value is kept: {line}"
    );
    for leaked in [world.subject.as_str(), "Failing row", "DETAIL", "detail:"] {
        assert!(!line.contains(leaked), "`{leaked}` reached the log: {line}");
    }
    // no code: a code is six digits and nothing else of the line is a run of six digits
    let digits = line
        .as_bytes()
        .split(|byte| !byte.is_ascii_digit())
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    assert!(
        digits < 6,
        "a run of six digits (a code?) in the log: {line}"
    );
    assert!(
        world.lines().is_empty(),
        "nothing else names the subject: {:?}",
        world.lines()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_check_failure_of_the_legacy_row_of_a_join_otp_is_logged_without_the_failing_row() {
    a_check_failure_of_the_legacy_row_is_logged_without_the_failing_row(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_check_failure_of_the_legacy_row_of_a_reconnect_otp_is_logged_without_the_failing_row() {
    a_check_failure_of_the_legacy_row_is_logged_without_the_failing_row(false).await;
}

/// The connection of the business database is really lost while the unified statement runs: a
/// trigger on `otps` terminates the backend of its own session and waits (the statement never
/// commits). The legacy row was committed before, so the mint answers 200 with the code enrolment
/// accepts, ONE warning names the subject and no code, and the next mint reconnects and works.
async fn a_connection_lost_during_the_unified_row_is_logged_and_the_mint_goes_on(join: bool) {
    let world = UnifiedOtpWorld::create(join).await;
    let first = world.mint().await;
    world
        .probe
        .batch_execute(
            "CREATE FUNCTION kill_unified_otp_session() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(5); RETURN NEW; END $$; \
             CREATE TRIGGER kill_unified_otp_session BEFORE INSERT OR UPDATE ON otps \
             FOR EACH ROW WHEN (NEW.otp_type IN ('cluster_join', 'server_reconnect')) \
             EXECUTE FUNCTION kill_unified_otp_session()",
        )
        .await
        .expect("install the trigger that kills the session");
    let second = world.mint().await;
    assert_ne!(second, first);
    assert_eq!(world.legacy().await, second);
    assert_eq!(world.unified().await, first, "the unified row never landed");
    let lines = world.lines();
    assert_eq!(lines.len(), 1, "exactly one warning: {lines:?}");
    let line = world.masked(&lines[0]);
    assert!(line.contains("WARN"), "{line}");
    for code in [first.as_str(), second.as_str()] {
        assert!(!line.contains(code), "the code {code} was logged: {line}");
    }
    assert!(world.enrolment_accepts(&second).await);
    world
        .probe
        .batch_execute("DROP TRIGGER kill_unified_otp_session ON otps")
        .await
        .expect("remove the trigger");
    // the next mint gets a fresh connection and writes both rows again
    let third = world.mint().await;
    assert_eq!(world.legacy().await, third);
    assert_eq!(world.unified().await, third);
    assert_eq!(world.lines(), lines, "nothing more is logged");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_lost_during_the_unified_row_of_a_join_otp_is_logged_and_the_mint_goes_on() {
    a_connection_lost_during_the_unified_row_is_logged_and_the_mint_goes_on(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_lost_during_the_unified_row_of_a_reconnect_otp_is_logged_and_the_mint_goes_on()
 {
    a_connection_lost_during_the_unified_row_is_logged_and_the_mint_goes_on(false).await;
}

/// A burst of mints of one subject: with a healthy table not one line is logged, with a failing
/// unified table every call answers 200 and logs exactly one warning (no call's warning is lost or
/// doubled), and no code of the burst is in any of them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_burst_of_join_mints_logs_nothing_when_healthy_and_one_warning_per_call_when_failing() {
    const BURST: usize = 12;
    let world = UnifiedOtpWorld::create(true).await;
    let healthy: Vec<String> =
        futures_util::future::join_all((0..BURST).map(|_| world.mint())).await;
    assert_eq!(world.lines(), Vec::<String>::new(), "a healthy burst logs");
    assert!(healthy.contains(&world.legacy().await));
    world
        .probe
        .batch_execute(REFUSE_UNIFIED_OTP_ROWS)
        .await
        .expect("install the refusing trigger");
    let failing: Vec<String> =
        futures_util::future::join_all((0..BURST).map(|_| world.mint())).await;
    assert!(
        failing.contains(&world.legacy().await),
        "the legacy row holds one of the codes of the burst"
    );
    let lines = world.lines();
    assert_eq!(lines.len(), BURST, "one warning per call: {lines:?}");
    for line in lines {
        let line = world.masked(&line);
        for code in healthy.iter().chain(failing.iter()) {
            assert!(!line.contains(code), "the code {code} was logged: {line}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn upgrade_hands_the_connected_agent_command_19_with_the_checksum_of_the_installed_binary() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &TestDirs::create()).await;
    let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
    let body = response.json();
    let sha = format!("{:x}", Sha256::digest(FAKE_AGENT_BINARY));
    assert_eq!(body["expectedSha256"], sha.as_str());
    assert_eq!(body["fileSize"], FAKE_AGENT_BINARY.len());

    let rx = built.agent_rx.as_mut().expect("the fake agent connection");
    let message = rx.try_recv().expect("the hub sent the agent a message");
    let Ok(crate::proto::v1::ServerToAgent {
        payload: Some(crate::proto::v1::server_to_agent::Payload::Command(command)),
    }) = message
    else {
        panic!("expected a command payload, got {message:?}");
    };
    assert_eq!(command.command_type, 19, "COMMAND_TYPE_UPGRADE_AGENT");
    assert_eq!(command.params["expected_sha256"], sha);
    assert_eq!(
        command.params["target_version"],
        crate::LATEST_AGENT_VERSION
    );
    assert_eq!(
        command.params["download_url"],
        format!("{PUBLIC_BASE_URL}/api/downloads/{LINUX_AGENT_FILE}"),
        "{:?}",
        command.params
    );
    assert_eq!(
        command.params["expected_size"],
        FAKE_AGENT_BINARY.len().to_string(),
        "the agent bounds its download with the size of the installed binary"
    );
    assert_eq!(
        command.params["signature_b64"], "",
        "no .sig sidecar installed"
    );
    assert!(rx.try_recv().is_err(), "exactly one message");
}

/// (VEZHA-74) The signature sidecar is read from the configured agent binary directory, the one
/// the binary and its checksum come from (here a temporary directory, never `/app/downloads`),
/// and trimmed; the answer and the command are otherwise those of an unsigned install.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_signature_sidecar_is_read_from_the_configured_agent_binary_directory() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    let signature = "c2lnbmF0dXJlLW9mLXRoZS1jb25maWd1cmVkLWRpcmVjdG9yeQ==";
    std::fs::write(
        dirs.agents_dir().join(format!("{LINUX_AGENT_FILE}.sig")),
        format!("  {signature}\n"),
    )
    .unwrap();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
    let params = upgrade_params_sent(&mut built).expect("the agent got command 19");
    assert_eq!(
        params["signature_b64"], signature,
        "the sidecar next to the binary in the configured directory, trimmed"
    );
    assert_eq!(
        params["expected_sha256"],
        format!("{:x}", Sha256::digest(FAKE_AGENT_BINARY)),
        "the binary of the same directory"
    );
    assert_eq!(params["expected_size"], FAKE_AGENT_BINARY.len().to_string());
    assert_eq!(
        params["download_url"],
        format!("{PUBLIC_BASE_URL}/api/downloads/{LINUX_AGENT_FILE}")
    );
}

/// (VEZHA-74) A sidecar that cannot be read as text (here a directory in its place) is no reason
/// to refuse or to fail the upgrade: the agent is sent an empty signature, as for an absent one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unreadable_signature_sidecar_is_sent_as_an_empty_signature() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    std::fs::create_dir(dirs.agents_dir().join(format!("{LINUX_AGENT_FILE}.sig"))).unwrap();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{}", response.text());
    let params = upgrade_params_sent(&mut built).expect("the agent got command 19");
    assert_eq!(params["signature_b64"], "");
}

/// (VEZHA-74) A missing binary in the configured directory is a 503 with the code of its own
/// (it was a 500 `0x000D0006`), no retry hint (nothing changes until the binary is installed),
/// and the agent is sent nothing, whether or not a sidecar is there.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_missing_agent_binary_answers_503_with_its_own_code_and_sends_nothing() {
    assert_clean_environment();
    let dirs = TestDirs::create();
    std::fs::remove_file(dirs.agents_dir().join(LINUX_AGENT_FILE)).unwrap();
    std::fs::write(
        dirs.agents_dir().join(format!("{LINUX_AGENT_FILE}.sig")),
        "c2ln",
    )
    .unwrap();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &dirs).await;
    let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("0x000D0017")),
        "{}",
        response.text()
    );
    assert_eq!(
        response.json()["error"],
        format!("agent binary {LINUX_AGENT_FILE} is not installed on the server").as_str()
    );
    assert!(
        response.header("retry-after").is_none(),
        "a retry changes nothing until the binary is installed"
    );
    assert!(
        upgrade_params_sent(&mut built).is_none(),
        "nothing was sent to the agent"
    );
    // the role check still comes first: a Manager is told 403, not that the binary is missing
    let manager = call(&built, Some(Who::Manager), "POST", UPGRADE, None).await;
    assert_eq!(manager.status, StatusCode::FORBIDDEN, "{}", manager.text());
}

/// (VEZHA-74) The unsupported-OS answer names the stored os and arch as plain text ("unknown"
/// for one that is not stored), with none of Rust's debug syntax (`Some(..)`, `None`, quotes).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_unsupported_os_message_has_no_rust_debug_syntax() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::AgentOffline, &TestDirs::create()).await;
    let response = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{db_server_id}/upgrade",
        None,
    )
    .await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::BAD_REQUEST, Some("0x000D0005")),
        "{}",
        response.text()
    );
    let message = response.json()["error"].as_str().unwrap().to_string();
    assert_eq!(
        message,
        "no agent binary available for os=freebsd arch=unknown"
    );
    for debug in ["Some(", "None", "\"", "\\"] {
        assert!(!message.contains(debug), "{debug:?} in {message:?}");
    }
}

/// What the agent was sent after one upgrade request: the parameters of its command 19.
fn upgrade_params_sent(built: &mut Built) -> Option<std::collections::HashMap<String, String>> {
    let rx = built.agent_rx.as_mut().expect("the fake agent connection");
    let mut found = None;
    while let Ok(Ok(message)) = rx.try_recv() {
        if let Some(crate::proto::v1::server_to_agent::Payload::Command(command)) = message.payload
            && command.command_type == 19
        {
            found = Some(command.params);
        }
    }
    found
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forged_host_headers_never_reach_the_download_url_the_agent_is_sent() {
    assert_clean_environment();
    let mut built = build_database_app(&SUITE, Env::AgentOnline, &TestDirs::create()).await;
    for (what, headers) in [
        ("Host", vec![("host", "attacker.example")]),
        (
            "X-Forwarded-Host and -Proto",
            vec![
                ("x-forwarded-host", "attacker.example:9999"),
                ("x-forwarded-proto", "http"),
            ],
        ),
        (
            "all three, a list in X-Forwarded-Host",
            vec![
                ("host", "attacker.example"),
                ("x-forwarded-host", "attacker.example, other.example"),
                ("x-forwarded-proto", "http, https"),
            ],
        ),
    ] {
        let fixture = built.fixture.as_ref().expect("a database app");
        let mut request = TestRequest::new("POST", &fixture.resolve(UPGRADE))
            .client_ip(&next_client_ip())
            .bearer(&built.app.stub.mint(&token_spec(Who::Owner, Some(fixture))));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = built.app.fetch(request).await;
        assert_eq!(
            response.status,
            StatusCode::ACCEPTED,
            "{what}: {}",
            response.text()
        );
        let body = response.json();
        let expected = format!("{PUBLIC_BASE_URL}/api/downloads/{LINUX_AGENT_FILE}");
        assert_eq!(
            body["downloadUrl"],
            expected.as_str(),
            "{what}: the response"
        );
        let params = upgrade_params_sent(&mut built).expect("the agent got command 19");
        assert_eq!(
            params["download_url"], expected,
            "{what}: what the agent was sent"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_public_base_url_the_upgrade_is_refused_and_the_agent_is_sent_nothing() {
    assert_clean_environment();
    let mut built =
        build_database_app(&SUITE, Env::AgentOnlineNoPublicBase, &TestDirs::create()).await;
    let response = call(&built, Some(Who::Owner), "POST", UPGRADE, None).await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("0x000D0016")),
        "{}",
        response.text()
    );
    assert!(
        response.text().contains("PUBLIC_BASE_URL"),
        "the refusal names the setting: {}",
        response.text()
    );
    assert!(
        upgrade_params_sent(&mut built).is_none(),
        "nothing was sent to the agent"
    );
    // the role check still comes first: a Manager is told 403, not that the setting is missing
    let manager = call(&built, Some(Who::Manager), "POST", UPGRADE, None).await;
    assert_eq!(manager.status, StatusCode::FORBIDDEN, "{}", manager.text());
}

/// (VEZHA-225 QA) The refusal is a statement about the server's configuration, so only a caller
/// who may upgrade the agent hears it: everyone else gets the answer the route gave before, and
/// nothing is sent to the agent whoever asks.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_public_base_url_only_a_caller_who_may_upgrade_hears_about_it() {
    assert_clean_environment();
    let mut built =
        build_database_app(&SUITE, Env::AgentOnlineNoPublicBase, &TestDirs::create()).await;
    for who in [
        Who::Viewer,
        Who::Manager,
        Who::Outsider,
        Who::User,
        Who::Blocked,
        Who::Deleted,
    ] {
        let response = call(&built, Some(who), "POST", UPGRADE, None).await;
        assert_ne!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}: {}",
            who.label(),
            response.text()
        );
        assert!(
            !response.text().contains("PUBLIC_BASE_URL"),
            "{}: {}",
            who.label(),
            response.text()
        );
        assert!(upgrade_params_sent(&mut built).is_none(), "{}", who.label());
    }
    for who in [Who::Owner, Who::ClusterAdmin] {
        let response = call(&built, Some(who), "POST", UPGRADE, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("0x000D0016")),
            "{}: {}",
            who.label(),
            response.text()
        );
        assert!(upgrade_params_sent(&mut built).is_none(), "{}", who.label());
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_removed_member_loses_access_on_the_next_request() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = call(&built, Some(Who::Viewer), "GET", CLUSTER, None).await;
    assert_eq!(before.status, StatusCode::OK);
    let removed = call(&built, Some(Who::Owner), "DELETE", MEMBER, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let after = call(&built, Some(Who::Viewer), "GET", CLUSTER, None).await;
    assert_eq!(
        (
            after.status,
            after.json()["code"].as_str().map(str::to_string)
        ),
        (StatusCode::FORBIDDEN, Some("0x00020001".to_string()))
    );
    let servers = call(&built, Some(Who::Viewer), "GET", SERVERS, None).await;
    assert_eq!(servers.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_empty_alias_clears_the_alias_and_the_other_fields_of_the_same_call_still_apply() {
    // VEZHA-169 (found by QA, the pinned VEZHA-66 defect): the `alias = NULL` statement has three
    // placeholders and the call bound four parameters, so every attempt answered 500
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const DB: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}";
    const ALIAS: &str = "SELECT COALESCE(alias, '<null>') FROM servers WHERE id = '{db_server_id}'";
    const NAME_AND_MODE: &str =
        "SELECT name || '/' || ingest_mode FROM servers WHERE id = '{db_server_id}'";
    assert_eq!(scalar(&built, ALIAS).await, "primary db");
    let name_and_mode = scalar(&built, NAME_AND_MODE).await;

    // an empty alias alone: 200, the alias is NULL, nothing else moved
    let cleared = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"alias":""}"#),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text());
    assert!(cleared.json()["alias"].is_null(), "{}", cleared.text());
    assert_eq!(scalar(&built, ALIAS).await, "<null>");
    assert_eq!(scalar(&built, NAME_AND_MODE).await, name_and_mode);

    // the other fields of the same call are bound too (name = $2, ingest_mode = $3)
    let set = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"alias":"again"}"#),
    )
    .await;
    assert_eq!(set.json()["alias"], "again", "{}", set.text());
    assert_eq!(scalar(&built, ALIAS).await, "again");
    let both = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"name":"db-renamed","ingestMode":"Ignore","alias":""}"#),
    )
    .await;
    assert_eq!(both.status, StatusCode::OK, "{}", both.text());
    assert_eq!(both.json()["name"], "db-renamed");
    assert!(both.json()["alias"].is_null());
    assert_eq!(scalar(&built, ALIAS).await, "<null>");
    assert_eq!(scalar(&built, NAME_AND_MODE).await, "db-renamed/Ignore");

    // an alias that is empty once cleaned (invisible characters only) clears it as well
    let set = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"alias":"third"}"#),
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.text());
    let blank = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some("{\"alias\":\" \\u200b\\u0000\\u3164 \"}"),
    )
    .await;
    assert_eq!(blank.status, StatusCode::OK, "{}", blank.text());
    assert_eq!(scalar(&built, ALIAS).await, "<null>");

    // a body without an alias leaves the alias alone
    call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"alias":"kept"}"#),
    )
    .await;
    let rename = call(
        &built,
        Some(Who::ClusterAdmin),
        "PUT",
        DB,
        Some(r#"{"name":"db-2"}"#),
    )
    .await;
    assert_eq!(rename.status, StatusCode::OK, "{}", rename.text());
    assert_eq!(scalar(&built, ALIAS).await, "kept");
}

/// What the stored alias of a server must be after one `PUT` (VEZHA-66).
#[derive(Clone, Debug, PartialEq, Eq)]
enum AliasAfter {
    /// the alias is cleared (stored NULL), the DTO says `"alias": null`
    Cleared,
    /// the body did not change the alias
    Kept,
    /// the alias was stored as this text
    Stored(String),
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_alias_of_a_server_put_follows_one_rule_for_every_value_and_every_role_that_may_write()
{
    // VEZHA-66 (the 500 of `{"alias":""}` was fixed by VEZHA-169; this is the regression matrix):
    // alias value x the three callers that may write a server (owner, cluster Admin, platform
    // admin). For every cell: the exact status, the DTO, the value read back from the table, the
    // rest of the row unchanged, the by-id read and the list showing the same alias, and the name
    // an incident of the server shows (VEZHA-120: the alias unless empty, else the server's name).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const ALIAS: &str = "SELECT COALESCE(alias, '<null>') FROM servers WHERE id = '{server_id}'";
    const REST: &str = "SELECT concat_ws('|', cluster_id, name, hostname, os, pinned_ip, \
         platform_paused, ingest_mode, ip_stick_mode, agent_version, arch, last_ip, has_gui) \
         FROM servers WHERE id = '{server_id}'";
    const INCIDENT: &str = "/api/clusters/{cluster_id}/incidents/{incident_id}";
    const SEED: &str = r#"{"alias":"seeded"}"#;

    let long_body = format!(r#"{{"alias":"{}"}}"#, "a".repeat(300));
    let cases: Vec<(&str, String, AliasAfter)> = vec![
        ("empty", r#"{"alias":""}"#.into(), AliasAfter::Cleared),
        (
            "whitespace only",
            r#"{"alias":"   \t  "}"#.into(),
            AliasAfter::Cleared,
        ),
        // `alias` is an `Option<String>`: an explicit null reads as "not sent", exactly like an
        // absent key, so it keeps the alias (it does not clear it; an empty string does)
        ("null", r#"{"alias":null}"#.into(), AliasAfter::Kept),
        ("absent", "{}".into(), AliasAfter::Kept),
        (
            "normal",
            r#"{"alias":"frontend"}"#.into(),
            AliasAfter::Stored("frontend".into()),
        ),
        (
            "padded",
            r#"{"alias":"  Front End  "}"#.into(),
            AliasAfter::Stored("Front End".into()),
        ),
        (
            "very long (300 characters, cut at 253 bytes, never refused)",
            long_body,
            AliasAfter::Stored("a".repeat(253)),
        ),
    ];

    let rest_before = scalar(&built, REST).await;
    let mut table = Vec::new();
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for (label, body, expected) in &cases {
            let cell = format!("{} / {label}", who.label());
            let seeded = call(&built, Some(who), "PUT", SERVER, Some(SEED)).await;
            assert_eq!(seeded.status, StatusCode::OK, "{cell}: {}", seeded.text());
            assert_eq!(scalar(&built, ALIAS).await, "seeded", "{cell}");

            let response = call(&built, Some(who), "PUT", SERVER, Some(body)).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{cell}: {}",
                response.text()
            );
            let dto = response.json();
            let (stored, dto_alias, shown_name) = match expected {
                AliasAfter::Cleared => ("<null>".to_string(), None, "web-01".to_string()),
                AliasAfter::Kept => (
                    "seeded".to_string(),
                    Some("seeded".to_string()),
                    "seeded".to_string(),
                ),
                AliasAfter::Stored(text) => (text.clone(), Some(text.clone()), text.clone()),
            };
            // the DTO: the alias key is always present (null when cleared), nothing else moved
            assert!(
                dto.as_object().is_some_and(|o| o.contains_key("alias")),
                "{cell}: {}",
                response.text()
            );
            assert_eq!(dto["alias"], serde_json::json!(dto_alias), "{cell}");
            assert_eq!(dto["name"], "web-01", "{cell}");
            assert_eq!(dto["hostname"], "web-01.example.test", "{cell}");
            assert_eq!(dto["ingestMode"], "Active", "{cell}");
            assert_eq!(dto["platformPaused"], false, "{cell}");
            // the table
            assert_eq!(scalar(&built, ALIAS).await, stored, "{cell}");
            assert_eq!(scalar(&built, REST).await, rest_before, "{cell}");
            // the by-id read and the list show the same alias
            let id = dto["id"].as_str().expect("the DTO has an id").to_string();
            let read = call(&built, Some(Who::Viewer), "GET", SERVER, None).await;
            assert_eq!(read.status, StatusCode::OK, "{cell}: {}", read.text());
            assert_eq!(read.json()["alias"], serde_json::json!(dto_alias), "{cell}");
            let list = call(&built, Some(Who::Viewer), "GET", SERVERS, None).await;
            assert_eq!(list.status, StatusCode::OK, "{cell}: {}", list.text());
            let listed = list
                .json()
                .as_array()
                .and_then(|all| all.iter().find(|s| s["id"] == id.as_str()).cloned())
                .unwrap_or_else(|| panic!("{cell}: the server is not listed: {}", list.text()));
            assert_eq!(listed["alias"], serde_json::json!(dto_alias), "{cell}");
            // the canonical display name of the server (VEZHA-120)
            let incident = call(&built, Some(Who::Owner), "GET", INCIDENT, None).await;
            assert_eq!(
                incident.status,
                StatusCode::OK,
                "{cell}: {}",
                incident.text()
            );
            assert_eq!(incident.json()["serverName"], shown_name.as_str(), "{cell}");
            let short = |text: &str| match text.len() {
                0..=24 => format!("{text:?}"),
                n => format!("<{n} bytes>"),
            };
            table.push(format!(
                "{:<16} {:<12} 200 stored {} shown {}",
                who.short(),
                label.split(' ').next().unwrap_or(label),
                short(&stored),
                short(&shown_name)
            ));
        }
    }
    eprintln!(
        "VEZHA-66 table (caller, alias value, answer):\n{}",
        table.join("\n")
    );

    // the callers that may not write refuse an empty alias like any other body and clear nothing;
    // a path cluster that does not own the server is a 404 for every caller, the admin included
    let refusals: [(Option<Who>, &str, StatusCode, &str); 7] = [
        (
            Some(Who::Manager),
            SERVER,
            StatusCode::FORBIDDEN,
            "0x00FF0005",
        ),
        (
            Some(Who::Viewer),
            SERVER,
            StatusCode::FORBIDDEN,
            "0x00FF0005",
        ),
        (
            Some(Who::Outsider),
            SERVER,
            StatusCode::FORBIDDEN,
            "0x00FF0004",
        ),
        (None, SERVER, StatusCode::UNAUTHORIZED, "0x00010023"),
        (
            Some(Who::Owner),
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
            StatusCode::NOT_FOUND,
            "0x00FF0003",
        ),
        (
            Some(Who::ClusterAdmin),
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
            StatusCode::NOT_FOUND,
            "0x00FF0003",
        ),
        (
            Some(Who::Admin),
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
            StatusCode::NOT_FOUND,
            "0x00FF0003",
        ),
    ];
    let seeded = call(&built, Some(Who::Owner), "PUT", SERVER, Some(SEED)).await;
    assert_eq!(seeded.status, StatusCode::OK, "{}", seeded.text());
    for (who, path, status, code) in refusals {
        let label = who.map_or("anonymous", Who::label);
        let refused = call(&built, who, "PUT", path, Some(r#"{"alias":""}"#)).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (status, Some(code)),
            "{label} on {path}: {}",
            refused.text()
        );
        assert_eq!(scalar(&built, ALIAS).await, "seeded", "{label} on {path}");
    }
    assert_eq!(scalar(&built, REST).await, rest_before);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_put_and_pause_answers_carry_the_server_exactly_as_the_get_does() {
    // VEZHA-71 (the pinned defect found by the VEZHA-45 suite): the UPDATE ... RETURNING lists
    // omitted last_ip and has_gui and the answer never resolved the licence level, so a client
    // that replaced its state with the answer of a PUT or a pause lost lastIp, hasGui and
    // effectiveLicenseLevel. Now both answer the representation of `GET .../servers/{id}`
    // (one mapper, `server_response_db`), for every caller that may write, for a server that
    // has the three (web: lastIp, hasGui false, a Total licence) and one that has none (db).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const DB_SERVER: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}";
    const DB_PAUSE: &str = "/api/clusters/{cluster_id}/servers/{db_server_id}/pause";

    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for (label, server_path, pause_path, has_them) in [
            ("web", SERVER, PAUSE, true),
            ("db", DB_SERVER, DB_PAUSE, false),
        ] {
            let cell = format!("{} / {label}", who.label());
            // the answers of the two writes, one after the other, each compared with a GET made
            // after it (so the pause is visible in both)
            for (what, path, body) in [
                ("PUT", server_path, r#"{"alias":"seventy-one"}"#),
                ("PUT", server_path, r#"{}"#),
                ("pause", pause_path, r#"{"platformPaused":true}"#),
                ("unpause", pause_path, r#"{"platformPaused":false}"#),
            ] {
                let cell = format!("{cell} / {what} {body}");
                let write = call(&built, Some(who), "PUT", path, Some(body)).await;
                assert_eq!(write.status, StatusCode::OK, "{cell}: {}", write.text());
                let read = call(&built, Some(Who::Viewer), "GET", server_path, None).await;
                assert_eq!(read.status, StatusCode::OK, "{cell}: {}", read.text());
                let (written, read) = (write.json(), read.json());
                for key in ["lastIp", "hasGui", "effectiveLicenseLevel"] {
                    assert_eq!(written.get(key), read.get(key), "{cell}: {key}");
                }
                // the whole representation is the one the GET gives
                assert_eq!(written, read, "{cell}");
                if has_them {
                    assert_eq!(written["lastIp"], "203.0.113.10", "{cell}");
                    assert_eq!(written["hasGui"], false, "{cell}");
                    assert_eq!(written["effectiveLicenseLevel"], "Total", "{cell}");
                } else {
                    // absent, not made up: the GET shows no hasGui and null for the other two
                    assert!(written["lastIp"].is_null(), "{cell}");
                    assert!(written.get("hasGui").is_none(), "{cell}: {written}");
                    assert!(written["effectiveLicenseLevel"].is_null(), "{cell}");
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cached_server_row_keeps_last_ip_has_gui_and_last_seen_after_a_put_or_a_pause() {
    // VEZHA-71: both writes put the row they just updated back into the in-memory store; that
    // row came from the RETURNING list, which dropped last_ip, has_gui and last_seen_at, so the
    // cache lost them until the next restart.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let first = call(
        &built,
        Some(Who::Owner),
        "PUT",
        SERVER,
        Some(r#"{"name":"web-cached"}"#),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let id: uuid::Uuid = first.json()["id"]
        .as_str()
        .and_then(|id| id.parse().ok())
        .expect("the answer has the server id");

    for (what, path, body) in [
        ("PUT", SERVER, r#"{"alias":"cached"}"#),
        ("pause", PAUSE, r#"{"platformPaused":true}"#),
    ] {
        let write = call(&built, Some(Who::Owner), "PUT", path, Some(body)).await;
        assert_eq!(write.status, StatusCode::OK, "{what}: {}", write.text());
        let store = built.app.state.store.read().await;
        let cached = store.servers.get(&id).expect("the server is cached");
        assert_eq!(cached.last_ip.as_deref(), Some("203.0.113.10"), "{what}");
        assert_eq!(cached.has_gui, Some(false), "{what}");
        assert!(cached.last_seen_at.is_some(), "{what}");
        assert_eq!(cached.name, "web-cached", "{what}");
    }
    let store = built.app.state.store.read().await;
    let cached = store.servers.get(&id).expect("the server is cached");
    assert_eq!(cached.alias.as_deref(), Some("cached"));
    assert!(cached.platform_paused);
}

/// Runs statements (no result wanted; VEZHA-70, 71 and 77 all use it) against the test database, `{name}` ids
/// resolved.
async fn exec_sql(built: &Built, sql: &str) {
    built.exec_sql("clusters-probe", sql).await;
}

/// VEZHA-71 QA: the answers of a PUT (alias set, empty body, alias and name together, alias
/// cleared) and of a pause and an unpause by the owner, a cluster Admin and a platform admin,
/// each compared whole with a GET made right after it. Returns the answer of the first write,
/// for the caller's own expectations.
async fn assert_writes_equal_get_vezha71(built: &Built, what: &str) -> serde_json::Value {
    let mut first = None;
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for (kind, path, body) in [
            ("PUT", SERVER, r#"{"alias":"qa-71"}"#),
            ("PUT", SERVER, r#"{}"#),
            (
                "PUT",
                SERVER,
                r#"{"name":"qa-71-name","alias":"qa-71-both"}"#,
            ),
            ("PUT", SERVER, r#"{"alias":""}"#),
            ("pause", PAUSE, r#"{"platformPaused":true}"#),
            ("unpause", PAUSE, r#"{"platformPaused":false}"#),
        ] {
            let cell = format!("{what} / {} / {kind} {body}", who.label());
            let write = call(built, Some(who), "PUT", path, Some(body)).await;
            assert_eq!(write.status, StatusCode::OK, "{cell}: {}", write.text());
            let read = call(built, Some(Who::Viewer), "GET", SERVER, None).await;
            assert_eq!(read.status, StatusCode::OK, "{cell}: {}", read.text());
            assert_eq!(write.json(), read.json(), "{cell}");
            first.get_or_insert_with(|| write.json());
        }
    }
    first.expect("at least one answer")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_put_and_pause_answers_follow_the_get_whatever_the_state_of_the_licence() {
    // VEZHA-71 QA: effectiveLicenseLevel of a write's answer is the GET's for every state of the
    // licence the one resolver judges (expired, paused, deleted, switched off, assignment
    // deactivated, a level nobody knows), and when the licence lookup FAILS (the table is gone
    // from under the handler: both answer null, no 500). A client that replaces its state with
    // the answer must never be told a level the GET would not tell.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;

    let held = assert_writes_equal_get_vezha71(&built, "active Total").await;
    assert_eq!(held["effectiveLicenseLevel"], "Total");

    for (state, break_it, mend_it) in [
        (
            "expired",
            "UPDATE licenses SET end_date = '2021-01-01' WHERE id = '{license_id}'",
            "UPDATE licenses SET end_date = '2099-12-31' WHERE id = '{license_id}'",
        ),
        (
            "paused",
            "UPDATE licenses SET paused_at = now() WHERE id = '{license_id}'",
            "UPDATE licenses SET paused_at = NULL WHERE id = '{license_id}'",
        ),
        (
            "deleted",
            "UPDATE licenses SET deleted_at = now() WHERE id = '{license_id}'",
            "UPDATE licenses SET deleted_at = NULL WHERE id = '{license_id}'",
        ),
        (
            "switched off",
            "UPDATE licenses SET is_active = FALSE WHERE id = '{license_id}'",
            "UPDATE licenses SET is_active = TRUE WHERE id = '{license_id}'",
        ),
        (
            "assignment deactivated",
            "UPDATE server_license_assignments SET deactivated_at = now() WHERE id = '{assignment_id}'",
            "UPDATE server_license_assignments SET deactivated_at = NULL WHERE id = '{assignment_id}'",
        ),
        (
            "unknown level",
            "UPDATE licenses SET level = 'Bogus' WHERE id = '{license_id}'",
            "UPDATE licenses SET level = 'Total' WHERE id = '{license_id}'",
        ),
        (
            "legacy spelling Level720",
            "UPDATE licenses SET level = 'Level720' WHERE id = '{license_id}'",
            "UPDATE licenses SET level = 'Total' WHERE id = '{license_id}'",
        ),
    ] {
        exec_sql(&built, break_it).await;
        let answer = assert_writes_equal_get_vezha71(&built, state).await;
        if state == "legacy spelling Level720" {
            assert_eq!(answer["effectiveLicenseLevel"], "720", "{state}");
        } else {
            assert!(
                answer["effectiveLicenseLevel"].is_null(),
                "{state}: {answer}"
            );
        }
        // the other two fields do not depend on the licence
        assert_eq!(answer["lastIp"], "203.0.113.10", "{state}");
        assert_eq!(answer["hasGui"], false, "{state}");
        exec_sql(&built, mend_it).await;
    }
    let mended = assert_writes_equal_get_vezha71(&built, "mended").await;
    assert_eq!(mended["effectiveLicenseLevel"], "Total");

    // the resolver FAILS (its table is not there): display semantics, null, and no error
    exec_sql(
        &built,
        "ALTER TABLE server_license_assignments RENAME TO sla_vezha71_gone",
    )
    .await;
    let failed = assert_writes_equal_get_vezha71(&built, "resolver failure").await;
    assert!(failed["effectiveLicenseLevel"].is_null(), "{failed}");
    assert_eq!(failed["lastIp"], "203.0.113.10");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_put_and_pause_answers_carry_the_web_discovery_flags_of_the_latest_sample_like_the_get()
{
    // VEZHA-71 QA: the shared mapper also adds the web-discovery flags of the latest telemetry
    // sample. With no sample they are absent (not false) in all three answers; with a sample
    // they are the GET's, and a stored sample that carries no discovery leaves them absent.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let server = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("server_id");

    let none = assert_writes_equal_get_vezha71(&built, "no sample").await;
    for key in [
        "webNativeDetected",
        "webStreamDetected",
        "webStreamContainers",
        "webLogsDisabled",
    ] {
        assert!(
            none.get(key).is_none(),
            "no sample: {key} is absent: {none}"
        );
    }

    let hub = built.app.state.agent_hub.clone();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let generation = hub.register(server, tx).await.generation;
    let mut sample = crate::proto::v1::TelemetrySample {
        server_id: server.to_string(),
        seq: 1,
        ..Default::default()
    };
    assert!(
        hub.store_telemetry(server, generation, sample.clone())
            .await
    );
    let bare = assert_writes_equal_get_vezha71(&built, "sample without discovery").await;
    assert!(bare.get("webNativeDetected").is_none(), "{bare}");

    sample.seq = 2;
    sample.web_discovery = Some(crate::proto::v1::WebServerDiscovery {
        native_detected: true,
        streamed_detected: false,
        streamed_containers: vec!["nginx-1".to_string()],
        logs_disabled: vec!["apache-2".to_string()],
    });
    assert!(hub.store_telemetry(server, generation, sample).await);
    let full = assert_writes_equal_get_vezha71(&built, "sample with discovery").await;
    assert_eq!(full["webNativeDetected"], true, "{full}");
    assert_eq!(full["webStreamDetected"], false, "{full}");
    assert_eq!(full["webStreamContainers"][0], "nginx-1", "{full}");
    assert_eq!(full["webLogsDisabled"][0], "apache-2", "{full}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_multibyte_or_dirty_alias_is_cut_on_a_character_boundary_and_cleaned_never_refused() {
    // VEZHA-66 QA: the matrix above cuts 300 ASCII characters. A 253-byte cut inside a UTF-8
    // character would panic or store invalid text (a 500), a NUL byte reaching Postgres would be
    // refused (a 500), and a name made only of invisible characters must clear like "".
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const ALIAS: &str = "SELECT COALESCE(alias, '<null>') FROM servers WHERE id = '{server_id}'";
    const BYTES: &str =
        "SELECT COALESCE(octet_length(alias), -1)::text FROM servers WHERE id = '{server_id}'";
    const SEED: &str = r#"{"alias":"seeded"}"#;
    let body = |alias: &str| format!(r#"{{"alias":{}}}"#, serde_json::json!(alias));
    // 253 is odd: 2-byte and 4-byte characters stop at 252, a 3-byte one at 252 or 253
    let cases: Vec<(&str, String, String)> = vec![
        ("2-byte x 300", "\u{e9}".repeat(300), "\u{e9}".repeat(126)),
        (
            "3-byte x 300",
            "\u{65e5}".repeat(300),
            "\u{65e5}".repeat(84),
        ),
        (
            "4-byte x 300",
            "\u{1F600}".repeat(300),
            "\u{1F600}".repeat(63),
        ),
        (
            "1 + 3-byte x 300 (exactly 253)",
            format!("a{}", "\u{65e5}".repeat(300)),
            format!("a{}", "\u{65e5}".repeat(84)),
        ),
        (
            "2 + 3-byte x 300 (the 253rd byte is inside a character)",
            format!("ab{}", "\u{65e5}".repeat(300)),
            format!("ab{}", "\u{65e5}".repeat(83)),
        ),
        ("NUL inside", "ab\u{0}cd".to_string(), "abcd".to_string()),
        (
            "bidi override inside",
            "a\u{202e}b".to_string(),
            "ab".to_string(),
        ),
        (
            "invisible characters around",
            "\u{200b}x\u{2060}y\u{feff}".to_string(),
            "xy".to_string(),
        ),
    ];
    for (label, alias, expected) in &cases {
        let seeded = call(&built, Some(Who::Owner), "PUT", SERVER, Some(SEED)).await;
        assert_eq!(seeded.status, StatusCode::OK, "{label}: {}", seeded.text());
        let response = call(&built, Some(Who::Owner), "PUT", SERVER, Some(&body(alias))).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{label}: {}",
            response.text()
        );
        assert_eq!(response.json()["alias"], expected.as_str(), "{label}");
        assert_eq!(scalar(&built, ALIAS).await, *expected, "{label}");
        assert_eq!(
            scalar(&built, BYTES).await,
            expected.len().to_string(),
            "{label}"
        );
        assert!(expected.len() <= 253, "{label}");
    }
    // nothing but characters that are dropped clears the alias, like an empty string
    for (label, alias) in [
        ("only NUL", "\u{0}"),
        (
            "only invisible and bidi",
            "\u{200b}\u{2060}\u{202e}\u{3164}",
        ),
        ("only a joiner", "\u{200d}"),
    ] {
        let seeded = call(&built, Some(Who::Owner), "PUT", SERVER, Some(SEED)).await;
        assert_eq!(seeded.status, StatusCode::OK, "{label}: {}", seeded.text());
        let response = call(&built, Some(Who::Owner), "PUT", SERVER, Some(&body(alias))).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{label}: {}",
            response.text()
        );
        assert!(response.json()["alias"].is_null(), "{label}");
        assert_eq!(scalar(&built, ALIAS).await, "<null>", "{label}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_creator_of_a_cluster_is_its_owner_without_a_member_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let members_before = scalar(&built, "SELECT count(*)::text FROM cluster_members").await;
    let created = call(
        &built,
        Some(Who::Outsider),
        "POST",
        CLUSTERS,
        Some(NEW_CLUSTER),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let id = created.json()["id"].as_str().unwrap().to_string();
    let role = call(
        &built,
        Some(Who::Outsider),
        "GET",
        &format!("/api/clusters/{id}/my-role"),
        None,
    )
    .await;
    assert_eq!(role.json()["role"], "Owner");
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM cluster_members").await,
        members_before,
        "ownership lives in clusters.owner_id only"
    );
}

// ---- licence assignment and licence ownership (VEZHA-73) ---------------------

/// The licence behind the ACTIVE assignment(s) of server web, comma-separated.
const ACTIVE_LICENSES_OF_WEB: &str = "SELECT coalesce(string_agg(license_id::text, ',' ORDER BY license_id::text), '') FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_of_the_cluster_owner_replaces_the_active_assignment() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, total);

    // The happy path of the rule, as a cluster Admin (not only the owner).
    let response = call(
        &built,
        Some(Who::ClusterAdmin),
        "POST",
        ASSIGNMENTS,
        Some(ASSIGN_SPARE),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    assert_eq!(response.json()["licenseId"], spare.as_str());
    assert_eq!(
        scalar(&built, ACTIVE_LICENSES_OF_WEB).await,
        spare,
        "the new assignment is the only active one"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND license_id = '{license_id}' AND deactivated_at IS NOT NULL"
        )
        .await,
        "1",
        "the previous assignment was closed, not deleted"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_denied_licence_leaves_the_current_assignment_of_the_server_untouched() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let total = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("license_id")
        .to_string();
    let all_rows = "SELECT coalesce(string_agg(license_id::text || '/' || coalesce(deactivated_at::text, 'active'), ',' ORDER BY license_id::text), '') FROM server_license_assignments WHERE server_id = '{server_id}'";
    let before = scalar(&built, all_rows).await;
    assert_eq!(before, format!("{total}/active"));

    // The cluster owner and a cluster Admin, with a licence of the other
    // customer: refused, and the server keeps its licence (the denial comes
    // before the statement that closes the current assignment).
    for who in [Who::Owner, Who::ClusterAdmin] {
        let response = call(
            &built,
            Some(who),
            "POST",
            ASSIGNMENTS,
            Some(r#"{"licenseId":"{foreign_license_id}"}"#),
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080039")),
            "{}",
            response.text()
        );
        assert_eq!(response.json()["error"], "license not found");
        assert_eq!(
            scalar(&built, all_rows).await,
            before,
            "{who:?}: no row added, none closed"
        );
    }
    // The server is still licensed by the same licence.
    assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, total);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unknown_licence_is_answered_exactly_like_a_foreign_one_and_changes_nothing() {
    // The ownership rule fails closed: an id that is not provably the owner's is
    // refused before the current assignment is closed, and the answer does not
    // say whether the id exists (VEZHA-73). A platform admin is exempt from the
    // ownership rule; its unknown id is the same 404 from the one statement of the
    // route (VEZHA-67, the next tests).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let all_rows = "SELECT coalesce(string_agg(license_id::text || '/' || coalesce(deactivated_at::text, 'active'), ',' ORDER BY license_id::text), '') FROM server_license_assignments WHERE server_id = '{server_id}'";
    let before = scalar(&built, all_rows).await;
    for who in [Who::Owner, Who::ClusterAdmin] {
        let foreign = call(
            &built,
            Some(who),
            "POST",
            ASSIGNMENTS,
            Some(r#"{"licenseId":"{foreign_license_id}"}"#),
        )
        .await;
        for unknown in [
            "00000000-0000-4000-8000-00000000dead",
            "00000000-0000-4000-8000-00000000DEAD",
        ] {
            let body = format!(r#"{{"licenseId":"{unknown}"}}"#);
            let response = call(&built, Some(who), "POST", ASSIGNMENTS, Some(&body)).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::NOT_FOUND, Some("0x00080039")),
                "{who:?}: {}",
                response.text()
            );
            assert_eq!(
                response.text(),
                foreign.text(),
                "{who:?}: unknown and foreign ids are told apart"
            );
        }
        assert_eq!(
            scalar(&built, all_rows).await,
            before,
            "{who:?}: no row added, none closed"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_of_a_cluster_member_is_not_the_cluster_owners_licence() {
    // The model has one owning customer per cluster (`clusters.owner_id`);
    // members only hold roles. A licence that belongs to the Admin member
    // themself is therefore a licence of ANOTHER customer for this cluster.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let members_licence = scalar(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id) \
         VALUES (gen_random_uuid(), '{admin_user_id}', 'Level360', '2020-01-01', 12, '2099-12-31', '{platform_admin_user_id}') \
         RETURNING id::text",
    )
    .await;
    let body = format!(r#"{{"licenseId":"{members_licence}"}}"#);
    for who in [Who::ClusterAdmin, Who::Owner] {
        let response = call(&built, Some(who), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080039")),
            "{who:?}: {}",
            response.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}'"
        )
        .await,
        "1",
        "nothing was assigned"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_may_attach_a_licence_of_another_customer() {
    // Pins today's behaviour: the licence-ownership rule of VEZHA-73 binds the
    // cluster roles only. A platform admin passes the role check as an
    // Owner-equivalent and is not asked whose licence it is (open question for
    // the product: is that intended, or should a platform admin go through
    // `issue-license`, which always issues to the cluster owner?).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let foreign = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("foreign_license_id")
        .to_string();
    let response = call(
        &built,
        Some(Who::Admin),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{foreign_license_id}"}"#),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    assert_eq!(response.json()["licenseId"], foreign.as_str());
    assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, foreign);
}

// ---- the licence assignment is one statement (VEZHA-67) ---------------------

/// Every assignment row of server web (licence, state), so "nothing changed" is byte for byte.
const ALL_ASSIGNMENT_ROWS_OF_WEB: &str = "SELECT coalesce(string_agg(license_id::text || '/' || coalesce(deactivated_at::text, 'active') || '/' || activates_at::text, ',' ORDER BY license_id::text, id::text), '') FROM server_license_assignments WHERE server_id = '{server_id}'";

/// The plain tier, no database: the writes of the assignment are ONE statement (a `WITH` of the
/// insert and the deactivation: no `BEGIN`, no second statement), the licence's existence is
/// checked in it (the insert reads FROM `licenses`), and the handler runs it once, with no
/// other write or read of the assignment around it.
#[test]
fn the_assignment_is_one_statement_and_the_handler_has_no_second_write() {
    let sql = crate::ASSIGN_LICENSE_SQL;
    assert!(sql.starts_with("WITH "), "{sql}");
    assert!(!sql.contains(';'), "one statement only: {sql}");
    assert_eq!(
        sql.matches("INSERT INTO server_license_assignments")
            .count(),
        1
    );
    assert_eq!(
        sql.matches("UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE")
            .count(),
        1
    );
    assert!(
        sql.contains("FROM licenses l WHERE l.id = $2"),
        "the insert reads the licence's row, so an unknown id inserts nothing: {sql}"
    );
    assert!(
        sql.contains("AND EXISTS (SELECT 1 FROM new_assignment)"),
        "the current assignment is closed only when the new one was inserted: {sql}"
    );
    assert!(!sql.to_uppercase().contains("BEGIN"));

    let source = include_str!("main.rs");
    let start = source.find("async fn assign_license_to_server(").unwrap();
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert_eq!(body.matches("ASSIGN_LICENSE_SQL").count(), 1);
    assert_eq!(body.matches(".execute(").count(), 0, "no second write");
    assert_eq!(body.matches("INSERT").count(), 0, "no second write");
    assert_eq!(body.matches("UPDATE").count(), 0, "no second write");
    // FLIPPED (VEZHA-33 S1, D3, the owner-delegated decision): the pin said "no transaction" for
    // the shared single connection. The statement is still ONE statement (asserted above), but two
    // attaches to one server on two pooled connections left two active assignments
    // (`parallel_assignments_to_one_server_leave_one_active_assignment`), so the handler runs it in
    // a transaction that first takes the server's advisory lock and the licence's (the trial rule).
    assert_eq!(body.matches(".begin()").count(), 1, "one transaction");
    assert_eq!(body.matches(".commit()").count(), 1, "committed once");
    assert_eq!(
        body.matches("lock_server_licenses(&tx, server_id, Some(license_id))")
            .count(),
        1,
        "the server's and the licence's advisory locks, taken in the transaction"
    );
    assert!(
        body.find(".begin()").unwrap() < body.find("lock_server_licenses(").unwrap()
            && body.find("lock_server_licenses(").unwrap()
                < body.find("ASSIGN_LICENSE_SQL").unwrap()
            && body.find("ASSIGN_LICENSE_SQL").unwrap() < body.find(".commit()").unwrap(),
        "BEGIN, then the locks, then the statement, then COMMIT"
    );
    assert!(
        crate::LICENSE_LOCK_SQL.contains("pg_advisory_xact_lock(")
            && crate::LICENSE_LOCK_SQL.contains("'vezha:license:' || $1::uuid::text"),
        "{}",
        crate::LICENSE_LOCK_SQL
    );
    assert!(
        body.contains("0x00080039"),
        "no row from the statement is the licence's 404"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_with_an_unknown_licence_is_not_found_and_changes_nothing() {
    // VEZHA-67: the platform admin is exempt from the ownership rule, and an unknown id used
    // to close the current assignment and then fail with a 500 (ACTIVE 1 -> 0). It is now the
    // 404 owners and Admins get (the same bytes), and nothing is written.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let total = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("license_id")
        .to_string();
    let licences = "SELECT count(*)::text FROM licenses";
    let (rows_before, licences_before) = (
        scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await,
        scalar(&built, licences).await,
    );
    assert_eq!(rows_before.matches("/active/").count(), 1, "{rows_before}");
    let owner = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#),
    )
    .await;
    assert_eq!(owner.status, StatusCode::NOT_FOUND, "{}", owner.text());
    for unknown in [
        "00000000-0000-4000-8000-00000000dead",
        "00000000-0000-4000-8000-00000000DEAD",
        "00000000-0000-0000-0000-000000000000",
    ] {
        let body = format!(r#"{{"licenseId":"{unknown}"}}"#);
        let response = call(&built, Some(Who::Admin), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080039")),
            "{unknown}: {}",
            response.text()
        );
        assert_eq!(response.json()["error"], "license not found");
        assert_eq!(
            response.text(),
            owner.text(),
            "{unknown}: the platform admin gets the owner's answer"
        );
        assert_eq!(
            scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await,
            rows_before,
            "{unknown}: no row added, none closed"
        );
        assert_eq!(scalar(&built, licences).await, licences_before);
    }
    assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, total);
}

/// Failure injection (the model is the VEZHA-85 test): a trigger raises on the insert of the
/// assignment, then another raises on the closing of the current one. Either way the answer is
/// the 500 and NOTHING is changed: the current assignment is still the only active one, no row
/// is added. With the triggers gone the same call works, so they were the only cause. Run for a
/// cluster owner, a cluster Admin and a platform admin (the three roads into the statement).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_insert_or_a_failing_close_leaves_the_current_assignment_active() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    let before = scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha67-fault",
    )
    .await
    .expect("connect the probe");
    for (event, planted) in [("INSERT", "the insert"), ("UPDATE", "the close")] {
        probe
            .batch_execute(&format!(
                "CREATE FUNCTION vezha67_fail() RETURNS trigger LANGUAGE plpgsql AS \
                 $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$; \
                 CREATE TRIGGER vezha67_fail BEFORE {event} ON server_license_assignments \
                 FOR EACH ROW EXECUTE FUNCTION vezha67_fail();"
            ))
            .await
            .expect("plant the failure");
        for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
            let body = format!(r#"{{"licenseId":"{spare}"}}"#);
            let failed = call(&built, Some(who), "POST", ASSIGNMENTS, Some(&body)).await;
            assert_eq!(
                (failed.status, code_of(&failed).as_deref()),
                (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
                "{who:?}, a failing {planted}: {}",
                failed.text()
            );
            assert!(
                !failed.text().contains("planted"),
                "the database's text is not shown: {}",
                failed.text()
            );
            assert_eq!(
                scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await,
                before,
                "{who:?}, a failing {planted}: nothing is left of the attempt"
            );
            assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, total);
        }
        probe
            .batch_execute(
                "DROP TRIGGER vezha67_fail ON server_license_assignments; \
                 DROP FUNCTION vezha67_fail();",
            )
            .await
            .expect("remove the failure");
    }
    let body = format!(r#"{{"licenseId":"{spare}"}}"#);
    let ok = call(&built, Some(Who::Admin), "POST", ASSIGNMENTS, Some(&body)).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    assert_eq!(ok.json()["licenseId"], spare.as_str());
    assert_eq!(scalar(&built, ACTIVE_LICENSES_OF_WEB).await, spare);
    assert_ne!(scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await, before);
}

/// Runs statements (no result) on a probe connection; `{name}` are fixture ids.
async fn run_sql(built: &Built, sql: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha67-qa-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(&fixture.resolve(sql))
        .await
        .expect("probe statement");
}

/// Every assignment row of the servers OTHER than web, byte for byte.
const ASSIGNMENT_ROWS_OF_OTHER_SERVERS: &str = "SELECT coalesce(string_agg(id::text || '/' || server_id::text || '/' || license_id::text || '/' || activates_at::text || '/' || coalesce(deactivated_at::text, 'active'), ',' ORDER BY id::text), '') FROM server_license_assignments WHERE server_id <> '{server_id}'";

/// VEZHA-67 QA. What the old two-statement route did for the cases around the main one stays
/// true of the one statement: the same licence again, history rows, a pending row, a server with
/// no assignment, a licence that starts in the future, the other servers' rows, the date of the
/// new row. The "NOT checked here as a defect" lines are today's behaviour, kept (the route
/// never asked whether the licence is paused, cancelled or deleted, nor did the old one).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_one_statement_keeps_the_dates_history_and_other_servers_of_the_old_route() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
    // A closed historical row, the row of step 1 below (VEZHA-76: it activates today, so it is in force at once and never pending) and a row on
    // another server of the cluster; web also has its one active assignment of the fixture.
    run_sql(
        &built,
        "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at) VALUES \
           ('00000000-0000-4000-8000-0000000a0001', '{server_id}', '{foreign_license_id}', '2019-01-01', '2019-06-30'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at) VALUES \
           ('00000000-0000-4000-8000-0000000a0002', '{db_server_id}', '{spare_license_id}', '2020-01-01', NULL);",
    )
    .await;
    let others_before = scalar(&built, ASSIGNMENT_ROWS_OF_OTHER_SERVERS).await;
    let history_row = "SELECT id::text || '/' || license_id::text || '/' || activates_at::text || '/' || deactivated_at::text FROM server_license_assignments WHERE id = '00000000-0000-4000-8000-0000000a0001'";
    let history_before = scalar(&built, history_row).await;

    // 1. The SAME licence again (the one the server holds): closed today, a new row active from
    //    TODAY (VEZHA-76: no gap day, the old one stopped licensing today), same licence id; the response is the new row.
    let again = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{license_id}"}"#),
    )
    .await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    let again = again.json();
    assert_eq!(again["licenseId"], total.as_str());
    assert_eq!(
        again["serverId"],
        fixture.id("server_id").to_string().as_str()
    );
    assert_eq!(again["activatesAt"], today.as_str());
    assert_eq!(again["deactivatedAt"], serde_json::Value::Null);
    assert_eq!(again["isPending"], false, "{again}");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND license_id = '{license_id}'"
        )
        .await,
        "2",
        "the old row stays, a new one is added"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND license_id = '{license_id}' AND activates_at = '2020-01-01' AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "1",
        "the old row was closed today and keeps its start"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL"
        )
        .await,
        "1"
    );
    // The statement does not see its own insert: the new row is not closed.
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE id = '{new_id}' AND deactivated_at IS NULL"
                .replace("{new_id}", again["id"].as_str().unwrap())
                .as_str()
        )
        .await,
        "1",
        "the row inserted by the statement is not the row it closes"
    );

    // 2. The row step 1 made (it activates today and is in force) is closed too, history rows are
    //    not touched, no other server's row changes.
    let pending = call(
        &built,
        Some(Who::ClusterAdmin),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    )
    .await;
    assert_eq!(pending.status, StatusCode::CREATED, "{}", pending.text());
    assert_eq!(pending.json()["licenseId"], spare.as_str());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL"
        )
        .await,
        "1"
    );
    // the one the previous call made (activates today) is closed, with today
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND license_id = '{license_id}' AND activates_at = CURRENT_DATE AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "1",
        "a pending row is closed as before"
    );
    assert_eq!(
        scalar(&built, history_row).await,
        history_before,
        "history is untouched"
    );
    assert_eq!(
        scalar(&built, ASSIGNMENT_ROWS_OF_OTHER_SERVERS).await,
        others_before,
        "no other server is touched"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE deactivated_at = CURRENT_DATE AND server_id = '{server_id}'"
        )
        .await,
        "2"
    );

    // 3. A server with NO assignment at all (db-01 here has only the row inserted above:
    //    remove it): created, nothing else closed, nothing else changed.
    run_sql(
        &built,
        "DELETE FROM server_license_assignments WHERE server_id = '{db_server_id}'",
    )
    .await;
    let web_rows = scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await;
    let fresh = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments",
        Some(r#"{"licenseId":"{license_id}"}"#),
    )
    .await;
    assert_eq!(fresh.status, StatusCode::CREATED, "{}", fresh.text());
    assert_eq!(fresh.json()["activatesAt"], today.as_str());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{db_server_id}'"
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{db_server_id}' AND deactivated_at IS NULL"
        )
        .await,
        "1"
    );
    assert_eq!(scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await, web_rows);

    // 4. A licence that starts in the future (and a short one that has ended): the assignment
    //    date does not read the licence's dates: it is today either way (VEZHA-76). Since the
    //    BERSERK fix batch 1 such a licence does not license the server today, so the previous
    //    assignment is NOT closed: every call below leaves one more open row.
    const OPEN_ROWS_OF_WEB: &str = "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL";
    let mut open_rows = 1;
    assert_eq!(scalar(&built, OPEN_ROWS_OF_WEB).await, "1");
    run_sql(
        &built,
        "UPDATE licenses SET start_date = CURRENT_DATE + 30, end_date = CURRENT_DATE + 400 WHERE id = '{spare_license_id}'",
    )
    .await;
    let future = call(
        &built,
        Some(Who::Admin),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    )
    .await;
    assert_eq!(future.status, StatusCode::CREATED, "{}", future.text());
    assert_eq!(future.json()["activatesAt"], today.as_str());
    assert_eq!(future.json()["isPending"], false);
    open_rows += 1;
    assert_eq!(
        scalar(&built, OPEN_ROWS_OF_WEB).await,
        open_rows.to_string(),
        "a licence that starts later does not release the previous assignment"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (start_date = CURRENT_DATE + 30 AND end_date = CURRENT_DATE + 400)::text FROM licenses WHERE id = '{spare_license_id}'"
        )
        .await,
        "true",
        "the licence itself is not written"
    );
    run_sql(
        &built,
        "UPDATE licenses SET start_date = '2020-01-01', end_date = CURRENT_DATE - 5 WHERE id = '{spare_license_id}'",
    )
    .await;
    let ended = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{spare_license_id}"}"#),
    )
    .await;
    assert_eq!(ended.status, StatusCode::CREATED, "{}", ended.text());
    assert_eq!(ended.json()["activatesAt"], today.as_str());
    open_rows += 1;
    assert_eq!(
        scalar(&built, OPEN_ROWS_OF_WEB).await,
        open_rows.to_string(),
        "a licence that has ended does not release the previous assignment"
    );

    // 5. A paused, cancelled or soft-deleted licence is accepted exactly as before (201), but
    //    since the BERSERK fix batch 1 it does not release the previous assignment either.
    for (what, set) in [
        ("paused", "paused_at = NOW()"),
        ("cancelled", "cancelled_at = NOW(), is_active = false"),
        ("soft-deleted", "deleted_at = NOW()"),
    ] {
        run_sql(
            &built,
            &format!("UPDATE licenses SET {set} WHERE id = '{{spare_license_id}}'"),
        )
        .await;
        for who in [Who::Owner, Who::Admin] {
            let response = call(
                &built,
                Some(who),
                "POST",
                ASSIGNMENTS,
                Some(r#"{"licenseId":"{spare_license_id}"}"#),
            )
            .await;
            assert_eq!(
                response.status,
                StatusCode::CREATED,
                "{what}, {who:?}: {}",
                response.text()
            );
            open_rows += 1;
            assert_eq!(
                scalar(&built, OPEN_ROWS_OF_WEB).await,
                open_rows.to_string(),
                "{what}, {who:?}: nothing was released"
            );
        }
    }
}

/// VEZHA-76 (berserk, an orchestrator default pending the owner's veto; TESTING.md "Licence
/// assignment: no gap day"). The plain tier: the new assignment activates on the database's
/// today and not the day after, and the old ones are still closed with the same date, so the
/// two dates agree (the resolver reads `deactivated_at IS NOT NULL` with no date comparison).
#[test]
fn the_new_assignment_activates_today_and_the_old_ones_close_today() {
    let sql = crate::ASSIGN_LICENSE_SQL;
    assert!(
        sql.contains("SELECT $3::uuid, $1::uuid, l.id, CURRENT_DATE FROM licenses l"),
        "the new assignment starts on the database's today: {sql}"
    );
    assert!(
        !sql.contains("CURRENT_DATE + 1") && !sql.contains("CURRENT_DATE+1"),
        "no day after: that was the one-day gap: {sql}"
    );
    assert!(
        sql.contains("SET deactivated_at = CURRENT_DATE"),
        "the old assignments close with the same date: {sql}"
    );
}

/// VEZHA-76. The day boundary, on DATABASE dates only (no wall clock: every date is read from or
/// written relative to the database's own `CURRENT_DATE`). Web holds the fixture's `Total`
/// licence A (from 2020); assigning the `Level360` licence B and then A again must leave the
/// server with EXACTLY ONE assignment in force on today AND on tomorrow (no gap day, no overlap
/// day), and the resolver (`load_licence_of_server`, which judges by the database's date) must
/// give B's level at once, then A's, with the licence's own end date. Before the change the
/// resolver answered "no licence" for the day (the ingest gate said Ignore).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reassignment_leaves_exactly_one_licence_in_force_today_and_tomorrow() {
    use crate::licence_resolver::Level;

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let server = fixture.id("server_id");
    let (total, spare) = (
        fixture.id("license_id").to_string(),
        fixture.id("spare_license_id").to_string(),
    );
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha76-boundary",
    )
    .await
    .expect("connect the probe");
    // How many assignments of web are in force on the database's day `CURRENT_DATE + n`, and
    // which licences: begun (`activates_at <= day`) and not deactivated.
    let in_force_on = |n: i32| {
        format!(
            "SELECT coalesce(string_agg(license_id::text, ',' ORDER BY license_id::text), '') \
             FROM server_license_assignments WHERE server_id = '{{server_id}}' \
             AND deactivated_at IS NULL AND activates_at <= CURRENT_DATE + {n}"
        )
    };
    let licence_now = || async {
        let held = crate::grpc_modes::load_licence_of_server(&probe, server)
            .await
            .expect("load the licence of the server");
        (held.judged_on, held.licence)
    };

    // the starting point: A alone, Total
    assert_eq!(scalar(&built, &in_force_on(0)).await, total);
    let (_, held) = licence_now().await;
    assert_eq!(held.expect("A licenses web").level, Level::Total);

    for (who, to, level, label) in [
        (Who::Owner, &spare, Level::L360, "A -> B (an owner)"),
        (Who::ClusterAdmin, &total, Level::Total, "B -> A (an Admin)"),
        (Who::Admin, &spare, Level::L360, "A -> B (a platform admin)"),
    ] {
        let body = format!(r#"{{"licenseId":"{to}"}}"#);
        let response = call(&built, Some(who), "POST", ASSIGNMENTS, Some(&body)).await;
        assert_eq!(
            response.status,
            StatusCode::CREATED,
            "{label}: {}",
            response.text()
        );
        // no gap day, no overlap day: exactly the new licence is in force today and tomorrow
        for n in [0, 1] {
            assert_eq!(
                scalar(&built, &in_force_on(n)).await,
                *to,
                "{label}: in force on today + {n}"
            );
        }
        // the resolver, which judges by the database's date, reflects the new licence at once
        let (judged_on, held) = licence_now().await;
        let held = held.unwrap_or_else(|| {
            panic!("{label}: the resolver finds no licence in force (a gap day), judged on {judged_on:?}")
        });
        assert_eq!(
            held.level, level,
            "{label}: the effective level is the new one"
        );
        assert_eq!(
            crate::datetime::day_to_string(held.expires_on),
            "2099-12-31",
            "{label}: the expiry is the new licence's own end date"
        );
        // the row the route made starts on the database's today (no clock in the test)
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT (activates_at = CURRENT_DATE)::text FROM server_license_assignments \
                     WHERE server_id = '{{server_id}}' AND license_id = '{to}' AND deactivated_at IS NULL"
                )
            )
            .await,
            "true",
            "{label}"
        );
    }
}

/// VEZHA-76: a FIRST assignment (the server holds none) and the SAME licence assigned again keep
/// their meaning: the first one is the only row and is in force today; the same licence again
/// closes the old row of it and opens a new one, still one in force. Customer-ownership denials
/// leave the rows untouched (VEZHA-73 is not changed by VEZHA-76).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_first_assignment_and_the_same_licence_again_leave_one_licence_in_force() {
    use crate::licence_resolver::Level;

    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (db_server, total) = (fixture.id("db_server_id"), fixture.id("license_id"));
    run_sql(
        &built,
        "DELETE FROM server_license_assignments WHERE server_id = '{db_server_id}'",
    )
    .await;
    let probe = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "vezha76-first",
    )
    .await
    .expect("connect the probe");
    let level_of_db_server = || async {
        crate::grpc_modes::load_licence_of_server(&probe, db_server)
            .await
            .expect("load the licence of the server")
            .licence
            .map(|l| l.level)
    };
    assert_eq!(
        level_of_db_server().await,
        None,
        "no assignment: no licence"
    );
    let path = "/api/clusters/{cluster_id}/servers/{db_server_id}/license-assignments";
    let body = format!(r#"{{"licenseId":"{total}"}}"#);
    for round in 1..=2 {
        let response = call(&built, Some(Who::Owner), "POST", path, Some(&body)).await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
        assert_eq!(
            level_of_db_server().await,
            Some(Level::Total),
            "round {round}: in force at once"
        );
        assert_eq!(
            scalar(
                &built,
                "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{db_server_id}' AND deactivated_at IS NULL AND activates_at <= CURRENT_DATE"
            )
            .await,
            "1",
            "round {round}"
        );
        assert_eq!(
            scalar(
                &built,
                "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{db_server_id}'"
            )
            .await,
            round.to_string(),
            "round {round}: the old row is kept as history"
        );
    }
    // a licence of another customer is still refused for an owner (VEZHA-73) and changes nothing
    let rows_before = scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await;
    let foreign = call(
        &built,
        Some(Who::Owner),
        "POST",
        ASSIGNMENTS,
        Some(r#"{"licenseId":"{foreign_license_id}"}"#),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text());
    assert_eq!(
        scalar(&built, ALL_ASSIGNMENT_ROWS_OF_WEB).await,
        rows_before
    );
}

/// VEZHA-67 QA: the malformed and the unknown ids, before the statement, change nothing. A
/// malformed licence id or server id is a 400 before any query; an unknown server (also for a
/// platform admin) writes nothing, whatever the status (the old route did UPDATE-then-INSERT
/// and failed the insert on the foreign key: still not a row).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn malformed_and_unknown_ids_write_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let all = "SELECT coalesce(string_agg(id::text || '/' || server_id::text || '/' || license_id::text || '/' || activates_at::text || '/' || coalesce(deactivated_at::text, 'active'), ',' ORDER BY id::text), '') FROM server_license_assignments";
    let before = scalar(&built, all).await;
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        for body in [
            r#"{"licenseId":"not-a-uuid"}"#,
            r#"{"licenseId":""}"#,
            r#"{"licenseId":null}"#,
            r#"{}"#,
            r#"{"licenseId":"{license_id};DROP TABLE licenses"}"#,
        ] {
            let response = call(&built, Some(who), "POST", ASSIGNMENTS, Some(body)).await;
            assert!(
                response.status.is_client_error(),
                "{who:?} {body}: {} {}",
                response.status,
                response.text()
            );
            assert_ne!(response.status, StatusCode::NOT_FOUND, "{who:?} {body}");
        }
        let response = call(
            &built,
            Some(who),
            "POST",
            "/api/clusters/{cluster_id}/servers/not-a-uuid/license-assignments",
            Some(r#"{"licenseId":"{spare_license_id}"}"#),
        )
        .await;
        assert!(response.status.is_client_error(), "{}", response.text());
        let unknown_server = call(
            &built,
            Some(who),
            "POST",
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/license-assignments",
            Some(r#"{"licenseId":"{spare_license_id}"}"#),
        )
        .await;
        assert!(
            unknown_server.status.is_client_error() || unknown_server.status.is_server_error(),
            "{who:?}: {}",
            unknown_server.text()
        );
        assert_ne!(unknown_server.status, StatusCode::CREATED, "{who:?}");
        assert_eq!(
            scalar(&built, all).await,
            before,
            "{who:?}: nothing was written"
        );
    }
    // The server of ANOTHER cluster through this cluster's path: no row for either.
    for who in [Who::Owner, Who::Admin] {
        let response = call(
            &built,
            Some(who),
            "POST",
            "/api/clusters/{cluster_id}/servers/{other_server_id}/license-assignments",
            Some(r#"{"licenseId":"{spare_license_id}"}"#),
        )
        .await;
        let wrote = scalar(&built, all).await != before;
        // {cluster_id} in the path is not checked against the server (VEZHA-69): a platform
        // admin reaches the other server's row, an owner of cluster A does not. Either way the
        // outcome is the same as before this change; what is checked here is only that a
        // refusal wrote nothing.
        if !response.status.is_success() {
            assert!(!wrote, "{who:?}: refused ({}) but wrote", response.status);
        }
        run_sql(
            &built,
            "DELETE FROM server_license_assignments WHERE server_id = '{other_server_id}'",
        )
        .await;
    }
}

/// VEZHA-67 QA, the parallel case inside ONE backend (every request shares the pool's one
/// connection and the one statement runs whole, so requests queue behind each other): eight
/// parallel assignments to one server, a mix of owners, Admins, platform admins, valid and
/// unknown licences, leave exactly one active assignment (the last statement's), one new row per
/// valid call and nothing for the unknown ones. (Across backend REPLICAS the statements are not
/// serialised: the known gap of TESTING.md, a partial unique index.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_assignments_to_one_server_leave_one_active_assignment() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let rows_of_web =
        "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}'";
    let active_of_web = "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL";
    for round in 0..4 {
        let rows_before: i64 = scalar(&built, rows_of_web).await.parse().unwrap();
        let answers = futures_util::future::join_all((0..8).map(|n| {
            let who = [Who::Owner, Who::ClusterAdmin, Who::Admin][n % 3];
            let body = if n % 4 == 3 {
                r#"{"licenseId":"00000000-0000-4000-8000-00000000dead"}"#
            } else if n % 2 == 0 {
                r#"{"licenseId":"{spare_license_id}"}"#
            } else {
                r#"{"licenseId":"{license_id}"}"#
            };
            let built = &built;
            async move { call(built, Some(who), "POST", ASSIGNMENTS, Some(body)).await }
        }))
        .await;
        let (mut created, mut missing) = (0, 0);
        for answer in &answers {
            match answer.status {
                StatusCode::CREATED => created += 1,
                StatusCode::NOT_FOUND => {
                    assert_eq!(code_of(answer).as_deref(), Some("0x00080039"));
                    missing += 1;
                }
                other => panic!("round {round}: {other}: {}", answer.text()),
            }
        }
        assert_eq!((created, missing), (6, 2), "round {round}");
        assert_eq!(
            scalar(&built, rows_of_web).await,
            (rows_before + created).to_string(),
            "round {round}: one new row per created answer, none for the unknown ids"
        );
        assert_eq!(
            scalar(&built, active_of_web).await,
            "1",
            "round {round}: one active assignment"
        );
    }
}

// ---- the cluster audit log needs the Admin role (VEZHA-138) -----------------

const AUDIT_ROLE_DENIAL: &str = "Admin or Owner role required to read the audit log";

/// `(status, code, error)` of an answer, `code` and `error` empty when it has none.
fn denial_of(response: &super::http_harness::HttpResponse) -> (StatusCode, String, String) {
    let body = response.json();
    (
        response.status,
        body["code"].as_str().unwrap_or_default().to_string(),
        body["error"].as_str().unwrap_or_default().to_string(),
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_page_window_is_clamped_and_never_overflows() {
    // VEZHA-130: the page size had no upper bound (any u32 went to LIMIT) and the offset was
    // computed by hand; both now come from `pagination::page_window` (page size at most 200).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let get = |query: &'static str| {
        let built = &built;
        async move {
            let path = format!("/api/clusters/{{cluster_id}}/audit?{query}");
            call(built, Some(Who::Owner), "GET", &path, None).await
        }
    };
    // (query, page served, page size served, rows on the page); the fixture has 2 audit rows
    for (query, page, size, rows) in [
        ("page=1&pageSize=1000000", 1u64, 200u64, 2usize),
        ("pageSize=201", 1, 200, 2),
        ("pageSize=200", 1, 200, 2),
        ("pageSize=0", 1, 1, 1),
        ("page=0&pageSize=2", 1, 2, 2),
        ("page=2&pageSize=1", 2, 1, 1),
        // the largest u32 page with the largest page size: far past the end, an empty page
        ("page=4294967295&pageSize=200", 4294967295, 200, 0),
        ("page=4294967295&pageSize=4294967295", 4294967295, 200, 0),
    ] {
        let response = get(query).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
        let body = response.json();
        assert_eq!(body["page"].as_u64(), Some(page), "{query}");
        assert_eq!(body["pageSize"].as_u64(), Some(size), "{query}");
        assert_eq!(body["total"], 2, "{query}");
        assert_eq!(
            body["items"].as_array().map(Vec::len),
            Some(rows),
            "{query}"
        );
    }
    // a page number that is not a u32 is refused by the query extractor (VEZHA-94), not computed
    for query in ["page=9223372036854775807&pageSize=2", "page=4294967296"] {
        let response = get(query).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            response.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_log_is_read_by_the_owner_and_admins_only() {
    // VEZHA-138: the rows carry what the terminal typed-line audit recorded, a
    // password typed at a sudo prompt included, so the read-only roles must not
    // read them. The role is checked after the membership: an outsider keeps the
    // "cluster access denied" answer of every cluster route.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let response = call(&built, Some(who), "GET", AUDIT, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{who:?}: {}",
            response.text()
        );
        assert_eq!(response.json()["total"], 2, "{who:?}: both fixture rows");
        assert_eq!(
            response.json()["items"].as_array().map(Vec::len),
            Some(2),
            "{who:?}"
        );
    }
    for who in [Who::Manager, Who::Viewer] {
        // the unfiltered read, a page, a date filter and a malformed one: the role
        // is decided before any of the parameters is looked at
        for path in [
            AUDIT,
            "/api/clusters/{cluster_id}/audit?page=1&pageSize=1",
            "/api/clusters/{cluster_id}/audit?from=2000-01-01T00:00:00Z&to=2099-01-01T00:00:00Z",
            "/api/clusters/{cluster_id}/audit?from=yesterday",
        ] {
            let response = call(&built, Some(who), "GET", path, None).await;
            assert_eq!(
                denial_of(&response),
                (
                    StatusCode::FORBIDDEN,
                    "0x00070005".to_string(),
                    AUDIT_ROLE_DENIAL.to_string()
                ),
                "{who:?} {path}"
            );
            assert!(
                !response.text().contains("AcknowledgeIncident")
                    && !response.text().contains("items"),
                "{who:?} {path}: the denial leaks no row: {}",
                response.text()
            );
        }
    }
    let outsider = call(&built, Some(Who::Outsider), "GET", AUDIT, None).await;
    assert_eq!(
        denial_of(&outsider),
        (
            StatusCode::FORBIDDEN,
            "0x00070002".to_string(),
            "cluster access denied".to_string()
        )
    );
    for (who, code) in [(Who::Blocked, "0x00010017"), (Who::Deleted, "0x00010016")] {
        let response = call(&built, Some(who), "GET", AUDIT, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some(code)),
            "{who:?}"
        );
    }
    let anonymous = call(&built, None, "GET", AUDIT, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    // a cluster that does not exist is still a 404 for a Viewer (it has no role there)
    let unknown = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/00000000-0000-4000-8000-00000000dead/audit",
        None,
    )
    .await;
    assert_eq!(
        (unknown.status, code_of(&unknown).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00070001"))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_denied_audit_read_runs_no_audit_query() {
    // The role is checked before the audit table is touched. Proof: audit_log is
    // renamed away and replaced by a view with one row per cluster whose every
    // read raises an error (a volatile row filter). An allowed caller then gets the 500 of the failed
    // query, which shows the trap fires; a denied caller still gets the 403, so
    // for it no statement reached audit_log (not the count, not the page).
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "audit-trap",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute(
            "ALTER TABLE audit_log RENAME TO audit_log_real; \
             CREATE FUNCTION audit_log_trap() RETURNS boolean LANGUAGE plpgsql VOLATILE AS \
               $$ BEGIN RAISE EXCEPTION 'audit_log must not be read'; END $$; \
             CREATE VIEW audit_log AS SELECT \
               gen_random_uuid() AS id, c.id AS cluster_id, 'User'::text AS actor_type, \
               c.owner_id AS actor_id, 'Trap'::text AS action, 'Cluster'::text AS resource_type, \
               NULL::uuid AS resource_id, NULL::jsonb AS metadata, NULL::text AS ip, \
               NOW() AS created_at \
             FROM clusters c WHERE audit_log_trap()",
        )
        .await
        .expect("replace audit_log with the trap");
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let response = call(&built, Some(who), "GET", AUDIT, None).await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{who:?}: the trap must fire for a caller who may read: {}",
            response.text()
        );
    }
    for who in [Who::Manager, Who::Viewer] {
        let response = call(&built, Some(who), "GET", AUDIT, None).await;
        assert_eq!(
            denial_of(&response),
            (
                StatusCode::FORBIDDEN,
                "0x00070005".to_string(),
                AUDIT_ROLE_DENIAL.to_string()
            ),
            "{who:?}: refused before the audit table is read"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_holder_reads_the_audit_log_unless_a_member_row_says_otherwise() {
    // `cluster_access_grants` is a table of older deployments that the business
    // schema never creates. Where it exists a grant holder acts as the owner
    // (get_caller_cluster_role_db), so it reads the audit log; a member row
    // outranks the grant, so a Viewer who also holds a grant stays a Viewer.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "audit-grants",
    )
    .await
    .expect("connect the probe");
    let fixture = built.fixture.as_ref().expect("a database app");
    let (cluster, outsider, viewer) = (
        fixture.id("cluster_id"),
        fixture.id("outsider_user_id"),
        fixture.id("user_id"),
    );
    // without the table the outsider has no access at all
    let before = call(&built, Some(Who::Outsider), "GET", AUDIT, None).await;
    assert_eq!(code_of(&before).as_deref(), Some("0x00070002"));
    client
        .batch_execute(&format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) \
             VALUES ('{cluster}', '{outsider}'), ('{cluster}', '{viewer}')"
        ))
        .await
        .expect("create the grants table");
    let granted = call(&built, Some(Who::Outsider), "GET", AUDIT, None).await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.text());
    assert_eq!(granted.json()["total"], 2);
    let viewer_with_grant = call(&built, Some(Who::Viewer), "GET", AUDIT, None).await;
    assert_eq!(
        denial_of(&viewer_with_grant),
        (
            StatusCode::FORBIDDEN,
            "0x00070005".to_string(),
            AUDIT_ROLE_DENIAL.to_string()
        )
    );
}

#[tokio::test]
async fn the_audit_log_needs_the_admin_role_without_a_business_database() {
    // The in-memory path (a dev fallback that always lists no row) applies the
    // same ladder with its own code, 0x00070006; a stored role that is not on
    // the ladder is refused too.
    let app = super::http_harness::TestApp::in_memory().await;
    let token = |email: &str, admin: bool| {
        let spec = TokenSpec::user(email);
        app.stub.mint(&if admin { spec.admin() } else { spec })
    };
    let read = |path: String, token: String| {
        let request = TestRequest::new("GET", &path)
            .client_ip(&next_client_ip())
            .bearer(&token);
        app.fetch(request)
    };
    let owner = token("owner@memory.test", false);
    let created = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .client_ip(&next_client_ip())
                .bearer(&owner)
                .json_body(NEW_CLUSTER),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster = created.json()["id"].as_str().unwrap().to_string();
    let path = format!("/api/clusters/{cluster}/audit");

    let roles = [
        ("admin@memory.test", "Admin", true),
        ("manager@memory.test", "Manager", false),
        ("viewer@memory.test", "Viewer", false),
        ("odd@memory.test", "Superuser", false),
    ];
    let mut tokens = Vec::new();
    for (email, role, _) in roles {
        let t = token(email, false);
        // the first request creates the user in the store
        let me = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .client_ip(&next_client_ip())
                    .bearer(&t),
            )
            .await;
        assert_eq!(me.status, StatusCode::OK);
        let id = {
            let store = app.state.store.read().await;
            *store.users_by_email.get(email).expect("user created")
        };
        let mut store = app.state.store.write().await;
        store
            .cluster_members
            .entry(cluster.parse().unwrap())
            .or_default()
            .insert(id, role.to_string());
        tokens.push(t);
    }
    let outsider = token("outsider@memory.test", false);
    let platform_admin = token("root@memory.test", true);

    let ok = read(path.clone(), owner).await;
    assert_eq!(ok.status, StatusCode::OK, "owner: {}", ok.text());
    assert_eq!(ok.json()["total"], 0);
    for ((email, role, allowed), t) in roles.iter().zip(tokens) {
        let response = read(path.clone(), t).await;
        if *allowed {
            assert_eq!(response.status, StatusCode::OK, "{email} ({role})");
        } else {
            assert_eq!(
                denial_of(&response),
                (
                    StatusCode::FORBIDDEN,
                    "0x00070006".to_string(),
                    AUDIT_ROLE_DENIAL.to_string()
                ),
                "{email} ({role})"
            );
        }
    }
    let response = read(path.clone(), platform_admin).await;
    assert_eq!(response.status, StatusCode::OK, "platform admin");
    let response = read(path, outsider).await;
    assert_eq!(
        denial_of(&response),
        (
            StatusCode::FORBIDDEN,
            "0x00070004".to_string(),
            "cluster access denied".to_string()
        ),
        "outsider"
    );
}

// ---- join and reconnect OTPs need the Admin role (VEZHA-197) ---------------
//
// `POST .../servers/generate-otp` and `POST .../servers/{id}/reconnect-otp` mint the
// code that lets its holder enrol a server into the cluster, or take over a server
// record and rotate its identity secret. Until VEZHA-197 any cluster member, a Viewer
// included, got a live code. The tests below pin the minimum role (`OTP_MINT_MIN_ROLE`,
// Admin: Owner and Admin pass, platform admins and grant holders count as Owner;
// Manager and Viewer are refused), on both storage paths, with no OTP written by a
// refusal, and the order of the checks: authentication, existence, membership, role.

const JOIN_OTP_DENIAL: &str = "Admin role or higher required to generate a server join OTP";
const RECONNECT_OTP_DENIAL: &str =
    "Admin role or higher required to generate a server reconnect OTP";

/// The two routes that mint an OTP, with every code they answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OtpRoute {
    Join,
    Reconnect,
}

impl OtpRoute {
    const ALL: [OtpRoute; 2] = [OtpRoute::Join, OtpRoute::Reconnect];

    /// The route template, `{cluster_id}` and `{server_id}` of cluster A / the web server.
    fn template(self) -> &'static str {
        match self {
            OtpRoute::Join => GENERATE_OTP,
            OtpRoute::Reconnect => RECONNECT_OTP,
        }
    }

    /// `(code, text)` of the role refusal on the database path / in memory.
    fn role_denial(self, in_memory: bool) -> (&'static str, &'static str) {
        match (self, in_memory) {
            (OtpRoute::Join, false) => ("0x0003002A", JOIN_OTP_DENIAL),
            (OtpRoute::Join, true) => ("0x0003002B", JOIN_OTP_DENIAL),
            (OtpRoute::Reconnect, false) => ("0x0003002C", RECONNECT_OTP_DENIAL),
            (OtpRoute::Reconnect, true) => ("0x0003002D", RECONNECT_OTP_DENIAL),
        }
    }

    /// `(code, text)` of the membership refusal of an outsider, unchanged by VEZHA-197.
    fn outsider_denial(self, in_memory: bool) -> (&'static str, &'static str) {
        match (self, in_memory) {
            (OtpRoute::Join, false) => ("0x0003000C", "cluster access denied"),
            (OtpRoute::Join, true) => ("0x0003000E", "cluster access denied"),
            (OtpRoute::Reconnect, false) => ("0x00030011", "server access denied"),
            (OtpRoute::Reconnect, true) => ("0x00030014", "server access denied"),
        }
    }

    /// `(code, text)` of the 404 of an unknown cluster (join) or server (reconnect).
    fn unknown_subject(self, in_memory: bool) -> (&'static str, &'static str) {
        match (self, in_memory) {
            (OtpRoute::Join, false) => ("0x0003000B", "cluster not found"),
            (OtpRoute::Join, true) => ("0x0003000D", "cluster not found"),
            (OtpRoute::Reconnect, false) => ("0x0003000F", "server not found"),
            (OtpRoute::Reconnect, true) => ("0x00030012", "server not found"),
        }
    }
}

fn refusal(status: StatusCode, (code, text): (&str, &str)) -> (StatusCode, String, String) {
    (status, code.to_string(), text.to_string())
}

/// Every row of the three OTP tables as one text, so that a refused call can be shown to
/// have changed none of them (a replaced code, a new row, a changed expiry).
const OTP_TABLES: &str = "SELECT COALESCE(string_agg(t, ' | ' ORDER BY t), '') FROM ( \
       SELECT 'join ' || cluster_id || ' ' || otp || ' ' || expires_at AS t FROM cluster_join_otps \
       UNION ALL SELECT 'reconnect ' || server_id || ' ' || otp || ' ' || expires_at FROM server_reconnect_otps \
       UNION ALL SELECT 'unified ' || otp_type || ' ' || subject_id || ' ' || otp || ' ' || expires_at FROM otps \
     ) o";

/// The in-process OTP store, as sorted text (the database path fills it as well).
async fn memory_otps(state: &crate::AppState) -> Vec<String> {
    let store = state.store.read().await;
    let mut rows: Vec<String> = store
        .otps
        .iter()
        .map(|((kind, subject), record)| {
            format!(
                "{kind} {subject} {} {}",
                record.otp,
                crate::to_rfc3339(record.expires_at)
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The OTP tables of the database and the in-process store, together.
async fn all_otps(built: &super::characterization::Built) -> (String, Vec<String>) {
    (
        scalar(built, OTP_TABLES).await,
        memory_otps(&built.app.state).await,
    )
}

fn is_enrolment_code(otp: &str) -> bool {
    crate::enrolment_code::is_new_format(otp)
}

/// What `who` gets from `route` on the fixture (cluster A, the web server) over the
/// database path: `None` for a minted code (200), else the refusal.
fn database_otp_refusal(
    actor: Actor,
    route: OtpRoute,
) -> Option<(StatusCode, &'static str, &'static str)> {
    let role = route.role_denial(false);
    let outsider = route.outsider_denial(false);
    match actor {
        Actor::Anonymous => Some((
            StatusCode::UNAUTHORIZED,
            "0x00010023",
            "missing bearer token",
        )),
        Actor::As(Who::Admin | Who::Owner | Who::ClusterAdmin) => None,
        Actor::As(Who::Manager | Who::Viewer) => Some((StatusCode::FORBIDDEN, role.0, role.1)),
        Actor::As(Who::Outsider | Who::User) => {
            Some((StatusCode::FORBIDDEN, outsider.0, outsider.1))
        }
        Actor::As(Who::Blocked) => Some((
            StatusCode::FORBIDDEN,
            "0x00010017",
            "account has been blocked",
        )),
        Actor::As(Who::Deleted) => Some((
            StatusCode::FORBIDDEN,
            "0x00010016",
            "account has been deleted",
        )),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_join_and_reconnect_otp_routes_need_the_admin_role_on_the_database() {
    // The matrix actor x route on the database path. The refusals run first, on one
    // database: each must leave the three OTP tables and the in-process store exactly
    // as they were (the seeded codes stay, none is replaced, none is added). Then the
    // callers that may mint get a live code that is stored in all of them.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for route in OtpRoute::ALL {
        let before = all_otps(&built).await;
        assert!(
            !before.0.is_empty() && !before.1.is_empty(),
            "the fixture has OTPs"
        );
        for actor in DB_ACTORS {
            let Some((status, code, text)) = database_otp_refusal(*actor, route) else {
                continue;
            };
            let who = match actor {
                Actor::Anonymous => None,
                Actor::As(who) => Some(*who),
            };
            let response = call(&built, who, "POST", route.template(), None).await;
            assert_eq!(
                denial_of(&response),
                refusal(status, (code, text)),
                "{route:?} as {actor:?}"
            );
            assert!(
                !response.text().contains("\"otp\"") && !response.text().contains("expiresAt"),
                "{route:?} as {actor:?}: the refusal carries no code: {}",
                response.text()
            );
            assert_eq!(
                all_otps(&built).await,
                before,
                "{route:?} as {actor:?}: a refused call wrote an OTP"
            );
        }
    }
    for route in OtpRoute::ALL {
        for actor in DB_ACTORS {
            if database_otp_refusal(*actor, route).is_some() {
                continue;
            }
            let Actor::As(who) = actor else {
                unreachable!("an anonymous caller is always refused")
            };
            let response = call(&built, Some(*who), "POST", route.template(), None).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{route:?} as {who:?}: {}",
                response.text()
            );
            let otp = response.json()["otp"].as_str().unwrap().to_string();
            assert!(is_enrolment_code(&otp), "{otp}");
            let (legacy, unified) = match route {
                OtpRoute::Join => (
                    "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'",
                    "SELECT otp FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
                ),
                OtpRoute::Reconnect => (
                    "SELECT otp FROM server_reconnect_otps WHERE server_id = '{server_id}'",
                    "SELECT otp FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'",
                ),
            };
            assert_eq!(scalar(&built, legacy).await, otp, "{route:?} as {who:?}");
            assert_eq!(scalar(&built, unified).await, otp, "{route:?} as {who:?}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_otp_call_creates_no_row_where_there_was_none() {
    // The fixture seeds a code for cluster A and the web server, so the matrix above can
    // only show that a refusal leaves a code alone. Here the subject has NO code: the
    // db server of cluster A, and cluster B with its server, where the Viewer and the
    // Manager (also members of B) are refused and the Admin of B mints.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "otp-no-row",
    )
    .await
    .expect("connect the probe");
    let fixture = built.fixture.as_ref().expect("a database app");
    let cluster_b = fixture.id("other_cluster_id");
    let (viewer, manager, admin) = (
        fixture.id("user_id"),
        fixture.id("manager_user_id"),
        fixture.id("admin_user_id"),
    );
    client
        .batch_execute(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
             ('{cluster_b}', '{viewer}', 'Viewer'), \
             ('{cluster_b}', '{manager}', 'Manager'), \
             ('{cluster_b}', '{admin}', 'Admin')"
        ))
        .await
        .expect("add members to cluster B");
    let join_b = "/api/clusters/{other_cluster_id}/servers/generate-otp";
    let reconnect_b = "/api/clusters/{other_cluster_id}/servers/{other_server_id}/reconnect-otp";
    let reconnect_db = "/api/clusters/{cluster_id}/servers/{db_server_id}/reconnect-otp";
    let rows_of = |subject: &'static str| {
        format!(
            "SELECT ((SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{subject}') \
             + (SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{subject}') \
             + (SELECT count(*) FROM otps WHERE subject_id = '{subject}'))::text"
        )
    };
    for (route, path, subject) in [
        (OtpRoute::Join, join_b, "{other_cluster_id}"),
        (OtpRoute::Reconnect, reconnect_b, "{other_server_id}"),
        (OtpRoute::Reconnect, reconnect_db, "{db_server_id}"),
    ] {
        for who in [Who::Viewer, Who::Manager] {
            let response = call(&built, Some(who), "POST", path, None).await;
            assert_eq!(
                denial_of(&response),
                refusal(StatusCode::FORBIDDEN, route.role_denial(false)),
                "{path} as {who:?}"
            );
            assert_eq!(
                scalar(&built, &rows_of(subject)).await,
                "0",
                "{path} as {who:?}: the refusal created a row"
            );
            assert!(
                memory_otps(&built.app.state)
                    .await
                    .iter()
                    .all(|row| !row.contains(&fixture.resolve(subject))),
                "{path} as {who:?}: the refusal created an in-process entry"
            );
        }
        // the Admin (of A, and of B through the member row added above) mints
        let allowed = call(&built, Some(Who::ClusterAdmin), "POST", path, None).await;
        assert_eq!(allowed.status, StatusCode::OK, "{path}: {}", allowed.text());
        assert_eq!(
            scalar(&built, &rows_of(subject)).await,
            "2",
            "{path}: an allowed call writes the legacy and the unified row"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_otp_role_is_the_callers_role_in_the_servers_own_cluster_not_the_one_in_the_path() {
    // `reconnect-otp` refuses a path whose cluster is not the server's (VEZHA-145), but the
    // role must come from the cluster of the SERVER, or a path naming a cluster where the
    // caller is an Admin would open a server of one where they are a Viewer.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "otp-path-cluster",
    )
    .await
    .expect("connect the probe");
    let fixture = built.fixture.as_ref().expect("a database app");
    let (cluster_b, viewer) = (fixture.id("other_cluster_id"), fixture.id("user_id"));
    // the Viewer of cluster A is an Admin of cluster B
    client
        .batch_execute(&format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster_b}', '{viewer}', 'Admin')"
        ))
        .await
        .expect("make the Viewer an Admin of B");
    let web_through_a = "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp";
    let web_through_b = "/api/clusters/{other_cluster_id}/servers/{server_id}/reconnect-otp";
    let b_through_b = "/api/clusters/{other_cluster_id}/servers/{other_server_id}/reconnect-otp";
    let b_through_a = "/api/clusters/{cluster_id}/servers/{other_server_id}/reconnect-otp";
    let before = all_otps(&built).await;
    // A's server, A's own path: the Viewer of A is refused although it is an Admin of B
    let refused = call(&built, Some(Who::Viewer), "POST", web_through_a, None).await;
    assert_eq!(
        denial_of(&refused),
        refusal(
            StatusCode::FORBIDDEN,
            OtpRoute::Reconnect.role_denial(false)
        ),
        "a Viewer of A, an Admin of B, on A's server"
    );
    assert_eq!(all_otps(&built).await, before);
    // the Admin of A is no member of B: B's server stays closed through B's own path
    let outsider = call(&built, Some(Who::ClusterAdmin), "POST", b_through_b, None).await;
    assert_eq!(
        denial_of(&outsider),
        refusal(
            StatusCode::FORBIDDEN,
            OtpRoute::Reconnect.outsider_denial(false)
        ),
        "an Admin of A, outsider of B, on B's server"
    );
    assert_eq!(all_otps(&built).await, before);
    // the Viewer, an Admin of B, mints for B's server through B's own path
    let allowed = call(&built, Some(Who::Viewer), "POST", b_through_b, None).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());
    // VEZHA-145: a path whose cluster is not the server's is the answer of an unknown server
    // (404 0x0003000F), whoever asks, and mints nothing: the two paths this test used to take
    // as the allowed ones (a Viewer of A with B in the path; the Viewer, an Admin of B, with A in
    // the path for B's server) no longer reach the role check at all
    let minted = all_otps(&built).await;
    for (who, path) in [
        (Who::Viewer, web_through_b),
        (Who::Viewer, b_through_a),
        (Who::ClusterAdmin, b_through_a),
    ] {
        let wrong = call(&built, Some(who), "POST", path, None).await;
        assert_eq!(
            wrong.status,
            StatusCode::NOT_FOUND,
            "{path}: {}",
            wrong.text()
        );
        assert_eq!(wrong.json()["code"], "0x0003000F", "{path}");
    }
    assert_eq!(all_otps(&built).await, minted);
    // and for a join, the cluster of the path is the subject: Admin of B only there
    let join_b = call(
        &built,
        Some(Who::Viewer),
        "POST",
        "/api/clusters/{other_cluster_id}/servers/generate-otp",
        None,
    )
    .await;
    assert_eq!(join_b.status, StatusCode::OK, "{}", join_b.text());
    let join_a = call(&built, Some(Who::Viewer), "POST", GENERATE_OTP, None).await;
    assert_eq!(
        denial_of(&join_a),
        refusal(StatusCode::FORBIDDEN, OtpRoute::Join.role_denial(false))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_grant_holder_mints_otps_unless_a_member_row_says_otherwise() {
    // `cluster_access_grants` exists only on older deployments; where it does, a grant
    // holder acts as the owner (get_caller_cluster_role_db), a member row outranks it.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "otp-grants",
    )
    .await
    .expect("connect the probe");
    let fixture = built.fixture.as_ref().expect("a database app");
    let (cluster, outsider, viewer) = (
        fixture.id("cluster_id"),
        fixture.id("outsider_user_id"),
        fixture.id("user_id"),
    );
    for route in OtpRoute::ALL {
        let before = call(&built, Some(Who::Outsider), "POST", route.template(), None).await;
        assert_eq!(
            denial_of(&before),
            refusal(StatusCode::FORBIDDEN, route.outsider_denial(false)),
            "{route:?}: without the table the outsider has no access"
        );
    }
    client
        .batch_execute(&format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) \
             VALUES ('{cluster}', '{outsider}'), ('{cluster}', '{viewer}')"
        ))
        .await
        .expect("create the grants table");
    for route in OtpRoute::ALL {
        let granted = call(&built, Some(Who::Outsider), "POST", route.template(), None).await;
        assert_eq!(
            granted.status,
            StatusCode::OK,
            "{route:?}: a grant holder: {}",
            granted.text()
        );
        let before = all_otps(&built).await;
        let viewer_with_grant =
            call(&built, Some(Who::Viewer), "POST", route.template(), None).await;
        assert_eq!(
            denial_of(&viewer_with_grant),
            refusal(StatusCode::FORBIDDEN, route.role_denial(false)),
            "{route:?}: a Viewer member who also holds a grant stays a Viewer"
        );
        assert_eq!(all_otps(&built).await, before);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_otp_role_check_comes_after_authentication_existence_and_membership() {
    // A caller who is refused earlier keeps the answer the route gave before VEZHA-197,
    // so an outsider cannot tell from a response that a role gate exists, and a Viewer
    // asking for a cluster or server that does not exist still gets the 404. Every row
    // here is the same before and after the role gate was added.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = all_otps(&built).await;
    let dead = "00000000-0000-4000-8000-00000000dead";
    for who in [Who::Viewer, Who::Manager, Who::Outsider] {
        let join = call(
            &built,
            Some(who),
            "POST",
            &format!("/api/clusters/{dead}/servers/generate-otp"),
            None,
        )
        .await;
        let reconnect = call(
            &built,
            Some(who),
            "POST",
            &format!("/api/clusters/{{cluster_id}}/servers/{dead}/reconnect-otp"),
            None,
        )
        .await;
        assert_eq!(
            denial_of(&join),
            refusal(StatusCode::NOT_FOUND, OtpRoute::Join.unknown_subject(false)),
            "an unknown cluster as {who:?}"
        );
        assert_eq!(
            denial_of(&reconnect),
            refusal(
                StatusCode::NOT_FOUND,
                OtpRoute::Reconnect.unknown_subject(false)
            ),
            "an unknown server as {who:?}"
        );
    }
    for route in OtpRoute::ALL {
        // a malformed id is a 400 before anything else, for a caller of any role
        let bad_path = route
            .template()
            .replace("{cluster_id}", "not-a-uuid")
            .replace("{server_id}", "not-a-uuid");
        for who in [Who::Viewer, Who::Owner] {
            let response = call(&built, Some(who), "POST", &bad_path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_REQUEST, Some("0x00FF0006")),
                "{route:?} {bad_path} as {who:?}"
            );
        }
        // a caller without a session never reaches the role check
        let anonymous = call(&built, None, "POST", route.template(), None).await;
        assert_eq!(
            (anonymous.status, code_of(&anonymous).as_deref()),
            (StatusCode::UNAUTHORIZED, Some("0x00010023")),
            "{route:?} anonymous"
        );
        // the outsider gets the membership refusal, not the role one
        let outsider = call(&built, Some(Who::Outsider), "POST", route.template(), None).await;
        assert_eq!(
            denial_of(&outsider),
            refusal(StatusCode::FORBIDDEN, route.outsider_denial(false)),
            "{route:?} outsider"
        );
    }
    assert_eq!(all_otps(&built).await, before, "none of these wrote an OTP");
}

/// The in-memory store, the cluster of `Memory` and the tokens of every kind of caller.
struct MemoryOtpWorld {
    app: super::http_harness::TestApp,
    cluster: uuid::Uuid,
    server: uuid::Uuid,
    tokens: Vec<(&'static str, String)>,
}

async fn memory_otp_world() -> MemoryOtpWorld {
    let app = super::http_harness::TestApp::in_memory().await;
    let token = |email: &str, admin: bool| {
        let spec = TokenSpec::user(email);
        app.stub.mint(&if admin { spec.admin() } else { spec })
    };
    let owner = token("owner@memory.test", false);
    let created = app
        .fetch(
            TestRequest::new("POST", "/api/clusters")
                .client_ip(&next_client_ip())
                .bearer(&owner)
                .json_body(NEW_CLUSTER),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cluster: uuid::Uuid = created.json()["id"].as_str().unwrap().parse().unwrap();
    let server = uuid::Uuid::new_v4();
    {
        let mut store = app.state.store.write().await;
        store.servers.insert(
            server,
            crate::Server {
                id: server,
                cluster_id: cluster,
                name: "s".into(),
                hostname: None,
                os: None,
                pinned_ip: None,
                platform_paused: false,
                ingest_mode: "Active".into(),
                alias: None,
                ip_stick_mode: false,
                created_at: crate::datetime::now(),
                agent_version: None,
                arch: None,
                last_ip: None,
                last_seen_at: None,
                has_gui: None,
            },
        );
    }
    let mut tokens = vec![("cluster owner", owner)];
    for (label, email, role) in [
        ("member Admin", "admin@memory.test", "Admin"),
        ("member Manager", "manager@memory.test", "Manager"),
        ("member Viewer", "viewer@memory.test", "Viewer"),
        (
            "member with an unknown role",
            "odd@memory.test",
            "Superuser",
        ),
        (
            "member with a lower-case role",
            "lower@memory.test",
            "admin",
        ),
        ("member with an empty role", "empty@memory.test", ""),
    ] {
        let t = token(email, false);
        // the first request creates the user in the store
        let me = app
            .fetch(
                TestRequest::new("GET", "/api/auth/me")
                    .client_ip(&next_client_ip())
                    .bearer(&t),
            )
            .await;
        assert_eq!(me.status, StatusCode::OK);
        let id = {
            let store = app.state.store.read().await;
            *store.users_by_email.get(email).expect("user created")
        };
        app.state
            .store
            .write()
            .await
            .cluster_members
            .entry(cluster)
            .or_default()
            .insert(id, role.to_string());
        tokens.push((label, t));
    }
    tokens.push(("platform admin", token("root@memory.test", true)));
    tokens.push(("outsider", token("outsider@memory.test", false)));
    MemoryOtpWorld {
        app,
        cluster,
        server,
        tokens,
    }
}

impl MemoryOtpWorld {
    fn path(&self, route: OtpRoute) -> String {
        match route {
            OtpRoute::Join => format!("/api/clusters/{}/servers/generate-otp", self.cluster),
            OtpRoute::Reconnect => format!(
                "/api/clusters/{}/servers/{}/reconnect-otp",
                self.cluster, self.server
            ),
        }
    }

    async fn post(&self, path: &str, token: Option<&str>) -> super::http_harness::HttpResponse {
        let mut request = TestRequest::new("POST", path).client_ip(&next_client_ip());
        if let Some(token) = token {
            request = request.bearer(token);
        }
        self.app.fetch(request).await
    }
}

#[tokio::test]
async fn the_alias_of_a_server_put_follows_the_same_rule_in_the_in_memory_twin() {
    // VEZHA-66 QA: the in-memory branch of `update_server` (no business database, a dev fallback)
    // is not reached by the database matrix; it must apply the same rule per value.
    let world = memory_otp_world().await;
    let path = format!("/api/clusters/{}/servers/{}", world.cluster, world.server);
    async fn alias_of(world: &MemoryOtpWorld) -> Option<String> {
        world.app.state.store.read().await.servers[&world.server]
            .alias
            .clone()
    }
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        ("empty", r#"{"alias":""}"#.into(), None),
        ("whitespace only", r#"{"alias":"  \t "}"#.into(), None),
        (
            "only invisible",
            "{\"alias\":\"\u{200b}\u{202e}\"}".into(),
            None,
        ),
        ("null", r#"{"alias":null}"#.into(), Some("seeded")),
        ("absent", "{}".into(), Some("seeded")),
        ("normal", r#"{"alias":"frontend"}"#.into(), Some("frontend")),
        (
            "padded",
            r#"{"alias":"  Front End  "}"#.into(),
            Some("Front End"),
        ),
    ];
    for who in ["cluster owner", "member Admin", "platform admin"] {
        let token = &world
            .tokens
            .iter()
            .find(|(label, _)| *label == who)
            .expect("a token of this caller")
            .1;
        for (label, body, expected) in &cases {
            world
                .app
                .state
                .store
                .write()
                .await
                .servers
                .get_mut(&world.server)
                .unwrap()
                .alias = Some("seeded".to_string());
            let response = world
                .app
                .fetch(
                    TestRequest::new("PUT", &path)
                        .client_ip(&next_client_ip())
                        .bearer(token)
                        .json_body(body),
                )
                .await;
            let cell = format!("{who} / {label}");
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{cell}: {}",
                response.text()
            );
            assert_eq!(
                response.json()["alias"],
                serde_json::json!(*expected),
                "{cell}"
            );
            assert_eq!(
                alias_of(&world).await.as_deref(),
                *expected,
                "{cell}: the store"
            );
        }
    }
    // a multibyte alias is cut on a character boundary, never refused
    let long = format!(r#"{{"alias":"{}"}}"#, "\u{65e5}".repeat(300));
    let token = &world.tokens[0].1;
    let response = world
        .app
        .fetch(
            TestRequest::new("PUT", &path)
                .client_ip(&next_client_ip())
                .bearer(token)
                .json_body(&long),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        alias_of(&world).await.as_deref(),
        Some("\u{65e5}".repeat(84).as_str())
    );
    // a Manager and an outsider are refused and clear nothing
    for who in ["member Manager", "outsider"] {
        let token = &world
            .tokens
            .iter()
            .find(|(label, _)| *label == who)
            .expect("a token of this caller")
            .1;
        let refused = world
            .app
            .fetch(
                TestRequest::new("PUT", &path)
                    .client_ip(&next_client_ip())
                    .bearer(token)
                    .json_body(r#"{"alias":""}"#),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{who}");
        assert_eq!(
            alias_of(&world).await.as_deref(),
            Some("\u{65e5}".repeat(84).as_str()),
            "{who}: the alias is untouched"
        );
    }
}

#[tokio::test]
async fn the_join_and_reconnect_otp_routes_need_the_admin_role_without_a_business_database() {
    // The in-memory path (a dev fallback) applies the same ladder with its own codes
    // (0x0003002B join, 0x0003002D reconnect); a stored role that is not on the ladder
    // is refused too. A refusal leaves the store without an entry, a pass stores the code.
    let world = memory_otp_world().await;
    assert!(world.app.state.business_db.is_none());
    assert!(memory_otps(&world.app.state).await.is_empty());
    for route in OtpRoute::ALL {
        let path = world.path(route);
        for (label, token) in &world.tokens {
            let allowed = matches!(*label, "cluster owner" | "member Admin" | "platform admin");
            let before = memory_otps(&world.app.state).await;
            let response = world.post(&path, Some(token)).await;
            if allowed {
                assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{route:?} as {label}: {}",
                    response.text()
                );
                let otp = response.json()["otp"].as_str().unwrap().to_string();
                assert!(is_enrolment_code(&otp), "{otp}");
                let stored = memory_otps(&world.app.state).await;
                assert!(
                    stored.iter().any(|row| row.contains(&format!(" {otp} "))),
                    "{route:?} as {label}: the minted code is the stored one"
                );
            } else {
                let expected = if *label == "outsider" {
                    route.outsider_denial(true)
                } else {
                    route.role_denial(true)
                };
                assert_eq!(
                    denial_of(&response),
                    refusal(StatusCode::FORBIDDEN, expected),
                    "{route:?} as {label}"
                );
                assert!(
                    !response.text().contains("\"otp\"") && !response.text().contains("expiresAt"),
                    "{route:?} as {label}: the refusal carries no code"
                );
                assert_eq!(
                    memory_otps(&world.app.state).await,
                    before,
                    "{route:?} as {label}: a refused call stored a code"
                );
            }
        }
    }
}

#[tokio::test]
async fn the_in_memory_otp_role_check_comes_after_authentication_and_existence() {
    let world = memory_otp_world().await;
    let token_of = |label: &str| -> String {
        world
            .tokens
            .iter()
            .find(|(l, _)| *l == label)
            .map(|(_, t)| t.clone())
            .expect("a token")
    };
    let dead = "00000000-0000-4000-8000-00000000dead";
    for label in ["member Viewer", "member Manager", "outsider"] {
        let token = token_of(label);
        let join = world
            .post(
                &format!("/api/clusters/{dead}/servers/generate-otp"),
                Some(&token),
            )
            .await;
        assert_eq!(
            denial_of(&join),
            refusal(StatusCode::NOT_FOUND, OtpRoute::Join.unknown_subject(true)),
            "an unknown cluster as {label}"
        );
        let reconnect = world
            .post(
                &format!(
                    "/api/clusters/{}/servers/{dead}/reconnect-otp",
                    world.cluster
                ),
                Some(&token),
            )
            .await;
        assert_eq!(
            denial_of(&reconnect),
            refusal(
                StatusCode::NOT_FOUND,
                OtpRoute::Reconnect.unknown_subject(true)
            ),
            "an unknown server as {label}"
        );
    }
    for route in OtpRoute::ALL {
        let anonymous = world.post(&world.path(route), None).await;
        assert_eq!(
            (anonymous.status, code_of(&anonymous).as_deref()),
            (StatusCode::UNAUTHORIZED, Some("0x00010023")),
            "{route:?} anonymous"
        );
    }
    assert!(memory_otps(&world.app.state).await.is_empty());
}

/// A fingerprint of the WHOLE database: for every table of the public schema, its name and an md5
/// of all its rows as text. The three OTP tables are not the only place a handler can write before
/// it checks the role (an audit row, a counter, a login record): comparing this before and after a
/// refused call shows that the refusal wrote nothing anywhere (VEZHA-197 QA).
async fn whole_database(client: &tokio_postgres::Client) -> Vec<(String, String)> {
    let tables = client
        .query(
            "SELECT table_name::text FROM information_schema.tables \
             WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
            &[],
        )
        .await
        .expect("list the tables");
    let mut fingerprint = Vec::new();
    for row in tables {
        let table: String = row.get(0);
        let sql = format!(
            "SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM public.\"{table}\" t"
        );
        let hash: String = client
            .query_one(sql.as_str(), &[])
            .await
            .expect("hash the table")
            .get(0);
        fingerprint.push((table, hash));
    }
    fingerprint
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refused_otp_call_writes_nothing_to_any_table() {
    // Added by the VEZHA-197 QA: the matrix above proves that a refusal leaves the three OTP
    // tables and the in-process store alone; a side effect placed BEFORE the role gate that is
    // not an OTP (an audit row, a counter) would pass it. Every refused role call must leave
    // every table of the database byte for byte as it was.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = crate::connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "otp-whole-database",
    )
    .await
    .expect("connect the probe");
    let table_count = whole_database(&client).await.len();
    assert!(
        table_count > 20,
        "the fingerprint covers the whole schema ({table_count} tables)"
    );
    for who in [Who::Viewer, Who::Manager] {
        // the first request of a user may record a login; that is not what is under test
        let warm_up = call(&built, Some(who), "GET", "/api/auth/me", None).await;
        assert_eq!(warm_up.status, StatusCode::OK, "{who:?}");
        for route in OtpRoute::ALL {
            let before = whole_database(&client).await;
            let response = call(&built, Some(who), "POST", route.template(), None).await;
            assert_eq!(
                denial_of(&response),
                refusal(StatusCode::FORBIDDEN, route.role_denial(false)),
                "{route:?} as {who:?}"
            );
            let after = whole_database(&client).await;
            let changed: Vec<&str> = before
                .iter()
                .zip(after.iter())
                .filter(|(b, a)| b != a)
                .map(|(b, _)| b.0.as_str())
                .collect();
            assert!(
                changed.is_empty(),
                "{route:?} as {who:?}: a refused call changed {changed:?}"
            );
            assert_eq!(before, after);
        }
    }
}

// ---- the metrics range reads the 1-minute aggregate (VEZHA-20) ---------------
//
// `GET .../metrics-range` reported the span of the RAW `metric_samples` (kept 7 days), so the range
// picker of the historical view understated the history the 1-minute aggregate (`metric_samples_1m`,
// kept 90 days, the table both historical routes read) can show. The span is now the aggregate's
// MIN/MAX bucket, extended by the raw table's freshest sample. The `seed_metrics` stand-in gives
// the web server two buckets on 2026-01-01 and raw samples ten minutes ago and now; these tests
// replace that with the history each case needs.

/// `sql` run on the metrics stand-in of the app, `{name}` being fixture ids.
async fn run_metrics_sql(built: &Built, sql: &str) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = crate::connect_postgres(metrics.url(), "vezha20-metrics-probe")
        .await
        .expect("connect the metrics probe");
    client
        .batch_execute(&fixture.resolve(sql))
        .await
        .expect("metrics probe statement");
}

/// `SELECT` of one text column on the metrics stand-in.
async fn metrics_scalar(built: &Built, sql: &str) -> String {
    let fixture = built.fixture.as_ref().expect("a database app");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = crate::connect_postgres(metrics.url(), "vezha20-metrics-probe")
        .await
        .expect("connect the metrics probe");
    client
        .query_one(fixture.resolve(sql).as_str(), &[])
        .await
        .expect("metrics probe query")
        .get::<_, String>(0)
}

/// The `{earliest, latest}` the route answers the owner for the web server of cluster A.
async fn metrics_range_of_web(built: &Built) -> serde_json::Value {
    let response = call(built, Some(Who::Owner), "GET", METRICS_RANGE, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(
        body.as_object().map(|o| o.len()),
        Some(2),
        "the answer has exactly earliest and latest: {body}"
    );
    body
}

/// Is the instant `value` (an RFC 3339 answer) between `from_ago` and `to_ago` BEFORE now?
/// Asked of the database that wrote the rows, so the test needs no clock of its own.
async fn answer_is_ago(
    built: &Built,
    value: &serde_json::Value,
    from_ago: &str,
    to_ago: &str,
) -> bool {
    let at = value.as_str().expect("a timestamp, not null");
    metrics_scalar(
        built,
        &format!(
            "SELECT (now() - '{at}'::timestamptz BETWEEN interval '{from_ago}' AND interval '{to_ago}')::text"
        ),
    )
    .await
        == "true"
}

/// Is the instant `value` exactly the one the statement `expr` (one timestamptz) selects? The
/// answer keeps the stored microseconds, so the comparison is exact.
async fn answer_equals(built: &Built, value: &serde_json::Value, expr: &str) -> bool {
    let at = value.as_str().expect("a timestamp, not null");
    metrics_scalar(
        built,
        &format!("SELECT ('{at}'::timestamptz = ({expr}))::text"),
    )
    .await
        == "true"
}

const OLDEST_BUCKET_OF_WEB: &str =
    "SELECT min(bucket) FROM metric_samples_1m WHERE server_id = '{server_id}'";
const NEWEST_BUCKET_OF_WEB: &str =
    "SELECT max(bucket) FROM metric_samples_1m WHERE server_id = '{server_id}'";
const OLDEST_RAW_OF_WEB: &str =
    "SELECT min(recorded_at) FROM metric_samples WHERE server_id = '{server_id}'";
const NEWEST_RAW_OF_WEB: &str =
    "SELECT max(recorded_at) FROM metric_samples WHERE server_id = '{server_id}'";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_metrics_range_of_a_server_with_30_days_of_buckets_reaches_back_30_days() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    // 30 days of 1-minute buckets, newest one minute ago; the raw table keeps ONLY the seed's
    // samples of the last ten minutes (production keeps 7 days there)
    run_metrics_sql(
        &built,
        "DELETE FROM metric_samples_1m WHERE server_id = '{server_id}';
         INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
             SELECT g, '{server_id}', 'cpu.total', 20, 10, 30, 6
             FROM generate_series(date_trunc('minute', now()) - interval '30 days',
                                  date_trunc('minute', now()) - interval '1 minute',
                                  interval '1 minute') g;",
    )
    .await;
    assert_eq!(
        metrics_scalar(
            &built,
            "SELECT count(*)::text FROM metric_samples_1m WHERE server_id = '{server_id}'"
        )
        .await,
        "43200"
    );

    let range = metrics_range_of_web(&built).await;

    // the oldest bucket, a minute-aligned instant 30 days back; before VEZHA-20 this was the
    // oldest RAW sample, ten minutes ago
    assert!(
        answer_is_ago(&built, &range["earliest"], "30 days", "30 days 2 minutes").await,
        "{range}"
    );
    assert!(
        answer_equals(&built, &range["earliest"], OLDEST_BUCKET_OF_WEB).await,
        "{range}"
    );
    // the freshest raw sample (now) is newer than the newest bucket (one minute ago)
    assert!(
        answer_equals(&built, &range["latest"], NEWEST_RAW_OF_WEB).await,
        "{range}"
    );
    assert_eq!(
        metrics_scalar(
            &built,
            &format!("SELECT (({NEWEST_RAW_OF_WEB}) > ({NEWEST_BUCKET_OF_WEB}))::text")
        )
        .await,
        "true"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_metrics_has_no_range() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    run_metrics_sql(
        &built,
        "DELETE FROM metric_samples WHERE server_id = '{server_id}';
         DELETE FROM metric_samples_1m WHERE server_id = '{server_id}';",
    )
    .await;

    let range = metrics_range_of_web(&built).await;

    assert!(range["earliest"].is_null(), "{range}");
    assert!(range["latest"].is_null(), "{range}");
    // the other servers' rows are not the web server's: the database server still has its sample
    assert_eq!(
        metrics_scalar(
            &built,
            "SELECT count(*)::text FROM metric_samples WHERE server_id = '{db_server_id}'"
        )
        .await,
        "1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn raw_samples_newer_than_the_newest_bucket_extend_the_latest_end_only() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    // buckets from 3 days ago to 2 hours ago (the aggregate has not caught up with now); raw
    // samples of the last two minutes
    run_metrics_sql(
        &built,
        "DELETE FROM metric_samples WHERE server_id = '{server_id}';
         DELETE FROM metric_samples_1m WHERE server_id = '{server_id}';
         INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
             SELECT g, '{server_id}', 'cpu.total', 20, 10, 30, 6
             FROM generate_series(date_trunc('minute', now()) - interval '3 days',
                                  date_trunc('minute', now()) - interval '2 hours',
                                  interval '1 hour') g;
         INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
             ('{server_id}', 'cpu.total', 11, now() - interval '90 seconds'),
             ('{server_id}', 'cpu.total', 12, now() - interval '20 seconds');",
    )
    .await;

    let range = metrics_range_of_web(&built).await;

    assert!(
        answer_equals(&built, &range["earliest"], OLDEST_BUCKET_OF_WEB).await,
        "the earliest end is the oldest bucket: {range}"
    );
    assert!(
        answer_is_ago(&built, &range["earliest"], "3 days", "3 days 2 minutes").await,
        "{range}"
    );
    assert!(
        answer_equals(&built, &range["latest"], NEWEST_RAW_OF_WEB).await,
        "the latest end is the freshest raw sample, not the bucket 2 hours back: {range}"
    );
    assert!(
        answer_is_ago(&built, &range["latest"], "19 seconds", "5 minutes").await,
        "{range}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_raw_samples_and_no_bucket_yet_reports_the_raw_span() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    run_metrics_sql(
        &built,
        "DELETE FROM metric_samples WHERE server_id = '{server_id}';
         DELETE FROM metric_samples_1m WHERE server_id = '{server_id}';
         INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
             ('{server_id}', 'cpu.total', 11, now() - interval '40 seconds'),
             ('{server_id}', 'cpu.total', 12, now() - interval '10 seconds');",
    )
    .await;

    let range = metrics_range_of_web(&built).await;

    assert!(
        answer_equals(&built, &range["earliest"], OLDEST_RAW_OF_WEB).await,
        "{range}"
    );
    assert!(
        answer_equals(&built, &range["latest"], NEWEST_RAW_OF_WEB).await,
        "{range}"
    );
    assert_ne!(range["earliest"], range["latest"], "{range}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_of_another_cluster_through_this_path_is_refused_like_an_unknown_one() {
    // VEZHA-145 (the path cluster must own the server) is unchanged by the new source: b-01 has
    // history of its own, and neither its span nor its existence is told through cluster A's path.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    run_metrics_sql(
        &built,
        "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
             VALUES (now() - interval '10 days', '{other_server_id}', 'cpu.total', 1, 1, 1, 1);",
    )
    .await;
    let foreign = "/api/clusters/{cluster_id}/servers/{other_server_id}/metrics-range";
    let unknown =
        "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/metrics-range";

    let through_a = call(&built, Some(Who::Owner), "GET", foreign, None).await;
    let unknown_server = call(&built, Some(Who::Owner), "GET", unknown, None).await;

    assert_eq!(
        denial_of(&through_a).0,
        StatusCode::NOT_FOUND,
        "{}",
        through_a.text()
    );
    assert_eq!(denial_of(&through_a), denial_of(&unknown_server));
    assert_eq!(through_a.text(), unknown_server.text());
    assert!(
        through_a.json().get("earliest").is_none(),
        "{}",
        through_a.text()
    );
    // through its own cluster the span of b-01 is served, which proves the row is read at all
    let through_b = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/clusters/{other_cluster_id}/servers/{other_server_id}/metrics-range",
        None,
    )
    .await;
    assert_eq!(through_b.status, StatusCode::OK, "{}", through_b.text());
    assert!(
        answer_is_ago(
            &built,
            &through_b.json()["earliest"],
            "10 days",
            "10 days 2 minutes"
        )
        .await,
        "{}",
        through_b.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rows_of_other_servers_never_widen_or_fill_the_range_of_this_one() {
    // VEZHA-20 QA: the query is per server (`WHERE server_id = $1` on BOTH tables). Rows of the other
    // servers and of a server id that only looks like this one (another case, a suffix), older,
    // newer and in the future than every row of this server, in the aggregate and in the raw table,
    // must change neither end of its span, nor make a server without data report one.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let others = "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count) VALUES
             (now() - interval '60 days', '{db_server_id}', 'cpu.total', 1, 1, 1, 1),
             (now() + interval '5 days',  '{db_server_id}', 'cpu.total', 1, 1, 1, 1),
             (now() - interval '45 days', '{other_server_id}', 'cpu.total', 1, 1, 1, 1),
             (now() - interval '50 days', upper('{server_id}'), 'cpu.total', 1, 1, 1, 1),
             (now() + interval '6 days',  '{server_id}0', 'cpu.total', 1, 1, 1, 1);
         INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
             ('{db_server_id}', 'cpu.total', 1, now() - interval '6 days'),
             ('{other_server_id}', 'cpu.total', 1, now() + interval '1 day'),
             (upper('{server_id}'), 'cpu.total', 1, now() - interval '6 days'),
             ('{server_id}0', 'cpu.total', 1, now() + interval '2 days');";

    // 1) this server has buckets from 3 days to 2 days ago and no raw sample: only those count
    run_metrics_sql(
        &built,
        &format!(
            "DELETE FROM metric_samples WHERE server_id = '{{server_id}}';
             DELETE FROM metric_samples_1m WHERE server_id = '{{server_id}}';
             INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT g, '{{server_id}}', 'cpu.total', 20, 10, 30, 6
                 FROM generate_series(date_trunc('minute', now()) - interval '3 days',
                                      date_trunc('minute', now()) - interval '2 days',
                                      interval '1 hour') g;
             {others}"
        ),
    )
    .await;
    let range = metrics_range_of_web(&built).await;
    assert!(
        answer_equals(&built, &range["earliest"], OLDEST_BUCKET_OF_WEB).await,
        "{range}"
    );
    assert!(
        answer_is_ago(&built, &range["earliest"], "3 days", "3 days 2 minutes").await,
        "{range}"
    );
    assert!(
        answer_equals(&built, &range["latest"], NEWEST_BUCKET_OF_WEB).await,
        "{range}"
    );
    assert!(
        answer_is_ago(&built, &range["latest"], "2 days", "2 days 2 minutes").await,
        "{range}"
    );
    // RFC 3339 in UTC, the format of every date-time field of the API (unchanged by VEZHA-20)
    for end in ["earliest", "latest"] {
        let text = range[end].as_str().expect("a timestamp");
        assert!(text.ends_with("+00:00") && text.contains('T'), "{range}");
    }

    // 2) this server has no row at all, the others still have theirs: no range
    run_metrics_sql(
        &built,
        "DELETE FROM metric_samples WHERE server_id = '{server_id}';
         DELETE FROM metric_samples_1m WHERE server_id = '{server_id}';",
    )
    .await;
    let range = metrics_range_of_web(&built).await;
    assert!(range["earliest"].is_null(), "{range}");
    assert!(range["latest"].is_null(), "{range}");
    assert_eq!(
        metrics_scalar(
            &built,
            "SELECT count(*)::text FROM metric_samples_1m WHERE server_id <> '{server_id}'"
        )
        .await,
        "5"
    );
}

// ---- server delete and cluster delete are one statement and leave no otps row (VEZHA-68) ----

/// The unified `otps` rows of the whole database as one text (type / subject / code) without the
/// one row the delete under test must remove: "nothing else was touched" is byte for byte.
const OTPS_EXCEPT_SERVER_RECONNECT_OF_WEB: &str = "SELECT coalesce(string_agg(otp_type || '/' || subject_id || '/' || otp, ',' ORDER BY otp_type, subject_id), '') FROM otps WHERE NOT (otp_type = 'server_reconnect' AND subject_id = '{server_id}')";
const OTPS_EXCEPT_CLUSTER_JOIN_OF_C: &str = "SELECT coalesce(string_agg(otp_type || '/' || subject_id || '/' || otp, ',' ORDER BY otp_type, subject_id), '') FROM otps WHERE NOT (otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}')";

/// The body of the first `async fn <name>(` of main.rs, up to its closing brace.
fn handler_source(name: &str) -> &'static str {
    let source = include_str!("main.rs");
    let start = source.find(&format!("async fn {name}(")).unwrap();
    let body = &source[start..];
    &body[..body.find("\n}\n").unwrap()]
}

/// The plain tier, no database: each delete is ONE `WITH ... DELETE` statement (no `BEGIN`, no
/// second statement) whose main statement is the row itself, and each handler runs it once and
/// has no other write on the database path.
#[test]
fn server_and_cluster_delete_are_one_statement_each_and_the_handlers_have_no_second_write() {
    for (sql, row) in [
        (
            crate::DELETE_SERVER_SQL,
            "DELETE FROM servers WHERE id = $1",
        ),
        (
            crate::DELETE_CLUSTER_SQL,
            "DELETE FROM clusters WHERE id = $1",
        ),
    ] {
        assert!(sql.starts_with("WITH "), "{sql}");
        assert!(!sql.contains(';'), "one statement only: {sql}");
        assert!(!sql.to_uppercase().contains("BEGIN"), "{sql}");
        assert!(sql.ends_with(row), "the row is the main statement: {sql}");
        assert_eq!(sql.matches("DELETE FROM otps").count(), 1, "{sql}");
    }
    let server = crate::DELETE_SERVER_SQL;
    assert!(server.contains("otp_type = 'server_reconnect' AND subject_id = $1"));
    assert!(server.contains("DELETE FROM incident_events"));
    assert!(server.contains("DELETE FROM incidents WHERE server_id = $1"));
    let position = |text: &str| server.find(text).unwrap();
    assert!(
        position("DELETE FROM incident_events") < position("DELETE FROM incidents")
            && position("DELETE FROM incidents") < position("DELETE FROM otps")
            && position("DELETE FROM otps") < position("DELETE FROM servers"),
        "events, incidents, otps, the server: the order the handler always used"
    );
    assert!(crate::DELETE_CLUSTER_SQL.contains("otp_type = 'cluster_join' AND subject_id = $1"));
    // the legacy `enrollment_otps` table of a database built by the .NET migrations (VEZHA-68
    // TL): never inside either one statement (a missing table would fail it); the server
    // delete runs a probe and, only when the table is there, one best-effort delete BEFORE it
    for sql in [crate::DELETE_SERVER_SQL, crate::DELETE_CLUSTER_SQL] {
        assert!(!sql.contains("enrollment_otps") && !sql.contains("server_certificates"));
    }
    assert!(crate::LEGACY_ENROLLMENT_OTPS_PROBE_SQL.contains("to_regclass('enrollment_otps')"));
    assert_eq!(
        crate::LEGACY_ENROLLMENT_OTPS_DELETE_SQL,
        "DELETE FROM enrollment_otps WHERE server_id = $1"
    );
    let helper = handler_source("delete_legacy_enrollment_otps");
    assert!(
        helper.find("LEGACY_ENROLLMENT_OTPS_PROBE_SQL").unwrap()
            < helper.find("LEGACY_ENROLLMENT_OTPS_DELETE_SQL").unwrap()
            && helper.contains("if !present"),
        "the legacy delete runs only after the probe found the table"
    );
    let handler = handler_source("delete_server");
    assert!(
        handler.find("delete_legacy_enrollment_otps(").unwrap()
            < handler.find(".execute(DELETE_SERVER_SQL").unwrap(),
        "the legacy cleanup comes before the one statement, as the old best-effort deletes did"
    );

    for (name, constant, guards) in [
        (
            "delete_server",
            "DELETE_SERVER_SQL",
            &[
                "require_server_cluster_admin_db",
                "0x0003001C",
                "0x0003001E",
            ][..],
        ),
        (
            "delete_cluster",
            "DELETE_CLUSTER_SQL",
            &["0x0002000B", "0x0002000C", "0x0002000D"][..],
        ),
    ] {
        let body = handler_source(name);
        assert_eq!(
            body.matches(&format!(".execute({constant}")).count(),
            1,
            "{name}: the handler runs its statement once"
        );
        assert_eq!(
            body.matches(".execute(").count(),
            1,
            "{name}: no second write"
        );
        assert_eq!(body.matches("DELETE FROM").count(), 0, "{name}");
        assert!(
            !body.contains("BEGIN") && !body.contains("transaction"),
            "{name}"
        );
        // the legacy table is named by the handler ONLY through the one best-effort call of the
        // server delete (VEZHA-68 TL), never by the cluster delete and never by a statement
        assert_eq!(
            body.matches("enrollment_otps").count(),
            usize::from(name == "delete_server"),
            "{name}"
        );
        for guard in guards {
            assert!(body.contains(guard), "{name}: the guard {guard} is gone");
        }
    }
}

/// Extra `otps` rows that must survive a delete: the same subject under another type, other
/// subjects under the same type, and a type this code does not know.
async fn plant_unrelated_otps(client: &tokio_postgres::Client, built: &Built) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, db, other_server, cluster_a, cluster_c) = (
        fixture.id("server_id"),
        fixture.id("db_server_id"),
        fixture.id("other_server_id"),
        fixture.id("cluster_id"),
        fixture.id("empty_cluster_id"),
    );
    client
        .batch_execute(&format!(
            "INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES \
             ('cluster_join', '{web}', '710001', NOW() + interval '10 minutes'), \
             ('server_reconnect', '{cluster_c}', '710002', NOW() + interval '10 minutes'), \
             ('server_reconnect', '{db}', '710003', NOW() + interval '10 minutes'), \
             ('server_reconnect', '{other_server}', '710004', NOW() + interval '10 minutes'), \
             ('server_reconnect', '{cluster_a}', '710005', NOW() + interval '10 minutes'), \
             ('other_kind', '{web}', '710006', NOW() + interval '10 minutes'), \
             ('other_kind', '{cluster_c}', '710007', NOW() + interval '10 minutes'), \
             ('cluster_join', '{other_server}', '710008', NOW() + interval '10 minutes'), \
             ('cluster_join', '{db}', '710009', NOW() + interval '10 minutes')",
            db = db,
        ))
        .await
        .expect("plant the unrelated otps rows");
}

async fn probe_client(built: &Built, name: &str) -> tokio_postgres::Client {
    crate::connect_postgres(built.app.db.as_ref().expect("a database").url(), name)
        .await
        .expect("connect the probe")
}

/// After a server delete no `server_reconnect` row of that subject is left in `otps`; the same
/// subject under another type, other subjects, other types and every other table are exactly as
/// they were, and the refused calls change nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_delete_removes_its_reconnect_code_and_leaves_every_other_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha68-server").await;
    plant_unrelated_otps(&client, &built).await;
    let web_code = "SELECT count(*)::text FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'";
    assert_eq!(scalar(&built, web_code).await, "1");
    let survivors = scalar(&built, OTPS_EXCEPT_SERVER_RECONNECT_OF_WEB).await;
    assert_eq!(survivors.matches(',').count(), 9 + 2 - 1, "{survivors}");

    // the refusals come first and write nothing
    let before = whole_database(&client).await;
    for (who, path, status, code) in [
        (Who::Manager, SERVER, StatusCode::FORBIDDEN, "0x00FF0005"),
        (
            Who::Owner,
            "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead",
            StatusCode::NOT_FOUND,
            "0x00FF0003",
        ),
        (
            Who::Owner,
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
            StatusCode::NOT_FOUND,
            "0x00FF0003",
        ),
    ] {
        let refused = call(&built, Some(who), "DELETE", path, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (status, Some(code)),
            "{path} as {who:?}: {}",
            refused.text()
        );
        assert_eq!(
            whole_database(&client).await,
            before,
            "{path}: nothing written"
        );
    }

    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(deleted.text(), "");
    assert_eq!(scalar(&built, web_code).await, "0");
    assert_eq!(
        scalar(&built, OTPS_EXCEPT_SERVER_RECONNECT_OF_WEB).await,
        survivors,
        "every other otps row is untouched"
    );
    for (what, sql, expected) in [
        (
            "the server",
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'",
            "0",
        ),
        (
            "the other servers",
            "SELECT count(*)::text FROM servers",
            "2",
        ),
        (
            "its incident and the events of it",
            "SELECT ((SELECT count(*) FROM incidents WHERE server_id = '{server_id}') + (SELECT count(*) FROM incident_events WHERE incident_id = '{incident_id}'))::text",
            "0",
        ),
        (
            "the incidents of other servers and of the cluster",
            "SELECT count(*)::text FROM incidents",
            "2",
        ),
        (
            "its per-table reconnect code and its assignments (foreign-key cascade, as before)",
            "SELECT ((SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{server_id}') + (SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'))::text",
            "0",
        ),
    ] {
        assert_eq!(scalar(&built, sql).await, expected, "{what}");
    }
    // the same call again is the unknown server it now is
    let again = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.text());

    // a server with no incident and no unified code of its own kind is deleted all the same,
    // and the same subject under another type stays
    let bare = call(
        &built,
        Some(Who::ClusterAdmin),
        "DELETE",
        "/api/clusters/{cluster_id}/servers/{db_server_id}",
        None,
    )
    .await;
    assert_eq!(bare.status, StatusCode::NO_CONTENT, "{}", bare.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(otp_type, ',' ORDER BY otp_type) FROM otps WHERE subject_id = '{db_server_id}'"
        )
        .await,
        "cluster_join",
        "the server_reconnect row of the db server went, its cluster_join row stays"
    );
}

/// After a cluster delete no `cluster_join` row of that cluster is left in `otps`; the same
/// subject under another type, other clusters' codes and every other table are as they were.
/// The refusals (a cluster that still has servers, a platform admin, a cluster Admin, an unknown
/// id) write nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_delete_removes_its_join_code_and_leaves_every_other_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha68-cluster").await;
    plant_unrelated_otps(&client, &built).await;
    let join_c = "SELECT count(*)::text FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}'";
    assert_eq!(scalar(&built, join_c).await, "1");
    let survivors = scalar(&built, OTPS_EXCEPT_CLUSTER_JOIN_OF_C).await;

    let before = whole_database(&client).await;
    for (who, path, status, code) in [
        // cluster A still has servers: the 409, and its join code stays
        (Who::Owner, CLUSTER, StatusCode::CONFLICT, "0x0002000D"),
        (
            Who::Admin,
            "/api/clusters/{empty_cluster_id}",
            StatusCode::FORBIDDEN,
            "0x0002000C",
        ),
        (
            Who::ClusterAdmin,
            "/api/clusters/{empty_cluster_id}",
            StatusCode::FORBIDDEN,
            "0x0002000C",
        ),
        (
            Who::Owner,
            "/api/clusters/00000000-0000-4000-8000-00000000dead",
            StatusCode::NOT_FOUND,
            "0x0002000B",
        ),
    ] {
        let refused = call(&built, Some(who), "DELETE", path, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (status, Some(code)),
            "{path} as {who:?}: {}",
            refused.text()
        );
        assert_eq!(
            whole_database(&client).await,
            before,
            "{path}: nothing written"
        );
    }

    let cluster_c = "/api/clusters/{empty_cluster_id}";
    let deleted = call(&built, Some(Who::Owner), "DELETE", cluster_c, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(deleted.text(), "");
    assert_eq!(scalar(&built, join_c).await, "0");
    assert_eq!(
        scalar(&built, OTPS_EXCEPT_CLUSTER_JOIN_OF_C).await,
        survivors,
        "every other otps row is untouched"
    );
    for (what, sql, expected) in [
        (
            "the cluster",
            "SELECT count(*)::text FROM clusters WHERE id = '{empty_cluster_id}'",
            "0",
        ),
        (
            "the other clusters",
            "SELECT count(*)::text FROM clusters",
            "2",
        ),
        (
            "its per-table join code, members and invitations (foreign-key cascade, as before)",
            "SELECT ((SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{empty_cluster_id}') + (SELECT count(*) FROM cluster_members WHERE cluster_id = '{empty_cluster_id}') + (SELECT count(*) FROM cluster_invitations WHERE cluster_id = '{empty_cluster_id}'))::text",
            "0",
        ),
        (
            "the join code of cluster A",
            "SELECT count(*)::text FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster_id}'",
            "1",
        ),
    ] {
        assert_eq!(scalar(&built, sql).await, expected, "{what}");
    }
    let again = call(&built, Some(Who::Owner), "DELETE", cluster_c, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.text());
}

/// Failure injection (the models are the VEZHA-85 and VEZHA-67 tests): a trigger raising on the
/// delete of one table, in turn, for every step of the statement (the incident events, the
/// incidents, the otps, the server or cluster row) and for a cascade step (the licence
/// assignments of a server, the members of a cluster). Whichever step fails, the answer is the
/// 500 and NOTHING is deleted, not the dependents that come before the failing step either:
/// every table is byte for byte as it was. With the triggers gone the same calls work, so the
/// triggers were the only cause.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_step_of_a_server_or_cluster_delete_leaves_nothing_deleted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha68-fault").await;
    plant_unrelated_otps(&client, &built).await;
    client
        .batch_execute(
            "CREATE FUNCTION vezha68_fail() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted failure'; END $f$;",
        )
        .await
        .expect("create the failing function");
    let before = whole_database(&client).await;
    let cluster_c = "/api/clusters/{empty_cluster_id}";
    for (path, tables) in [
        (
            SERVER,
            &[
                "incident_events",
                "incidents",
                "otps",
                "servers",
                "server_license_assignments",
            ][..],
        ),
        (cluster_c, &["otps", "clusters", "cluster_members"][..]),
    ] {
        for table in tables {
            client
                .batch_execute(&format!(
                    "CREATE TRIGGER vezha68_fail BEFORE DELETE ON {table} \
                     FOR EACH ROW EXECUTE FUNCTION vezha68_fail()"
                ))
                .await
                .expect("plant the failure");
            let failed = call(&built, Some(Who::Owner), "DELETE", path, None).await;
            assert_eq!(
                (failed.status, code_of(&failed).as_deref()),
                (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00FF0002")),
                "{path}, a failing {table}: {}",
                failed.text()
            );
            assert!(
                !failed.text().contains("planted"),
                "the database's text is not shown: {}",
                failed.text()
            );
            assert_eq!(
                whole_database(&client).await,
                before,
                "{path}, a failing {table}: nothing is left of the attempt"
            );
            client
                .batch_execute(&format!("DROP TRIGGER vezha68_fail ON {table}"))
                .await
                .expect("remove the failure");
        }
    }
    // the triggers are gone: both calls work and take their codes with them
    let server = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(server.status, StatusCode::NO_CONTENT, "{}", server.text());
    let cluster = call(&built, Some(Who::Owner), "DELETE", cluster_c, None).await;
    assert_eq!(cluster.status, StatusCode::NO_CONTENT, "{}", cluster.text());
    assert_ne!(whole_database(&client).await, before);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE (otp_type = 'server_reconnect' AND subject_id = '{server_id}') OR (otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}')"
        )
        .await,
        "0"
    );
}

// ---- TL of VEZHA-68: a database built by the retired .NET migrations ----

/// `enrollment_otps` and `server_certificates` as the retired .NET `InitialCreate` migration
/// made them (`enrollment_otps.server_id` a plain foreign key: no ON DELETE action).
const LEGACY_DOTNET_TABLES_SQL: &str = "\
    CREATE TABLE enrollment_otps ( \
        id uuid PRIMARY KEY, \
        cluster_id uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE, \
        server_id uuid NULL REFERENCES servers(id), \
        otp_hash text NOT NULL, type text NOT NULL, \
        expires_at timestamptz NOT NULL, used_at timestamptz NULL); \
    CREATE TABLE server_certificates ( \
        id uuid PRIMARY KEY, \
        server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE, \
        serial varchar(64) NOT NULL, \
        not_before timestamptz NOT NULL, not_after timestamptz NOT NULL, \
        revoked_at timestamptz NULL);";

/// A production database that was created by the .NET migrations and never rebuilt still has the
/// legacy `enrollment_otps` table, and a row of it that names a server blocks that server's row
/// (a plain foreign key). The old handler deleted such a row first, ignoring errors; the one
/// statement alone would turn the server's delete into a 500. `delete_legacy_enrollment_otps`
/// keeps the old behaviour on such a database and costs one probe on every other. The test
/// proves the premise (the one statement alone fails on the foreign key and changes nothing),
/// then that the route deletes the server, takes only that server's legacy rows (and the
/// certificate by cascade), and leaves the other server's legacy row, the cluster-level row and
/// every other table as they were. Without the legacy table (every other test of this suite) the
/// route is unchanged.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_delete_on_a_database_with_the_legacy_enrollment_otps_table_still_works() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha68-legacy").await;
    plant_unrelated_otps(&client, &built).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, db, cluster_a) = (
        fixture.id("server_id"),
        fixture.id("db_server_id"),
        fixture.id("cluster_id"),
    );
    async fn legacy_table_present(client: &tokio_postgres::Client) -> bool {
        client
            .query_one(crate::LEGACY_ENROLLMENT_OTPS_PROBE_SQL, &[])
            .await
            .expect("probe")
            .get::<_, bool>(0)
    }
    assert!(
        !legacy_table_present(&client).await,
        "the test schema has no legacy table"
    );
    client
        .batch_execute(LEGACY_DOTNET_TABLES_SQL)
        .await
        .expect("create the legacy tables");
    assert!(legacy_table_present(&client).await);
    client
        .batch_execute(&format!(
            "INSERT INTO enrollment_otps (id, cluster_id, server_id, otp_hash, type, expires_at) VALUES \
             (gen_random_uuid(), '{cluster_a}', '{web}', 'h1', 'reconnect', NOW() + interval '1 hour'), \
             (gen_random_uuid(), '{cluster_a}', '{web}', 'h2', 'enroll', NOW() - interval '1 hour'), \
             (gen_random_uuid(), '{cluster_a}', '{db}', 'h3', 'reconnect', NOW() + interval '1 hour'), \
             (gen_random_uuid(), '{cluster_a}', NULL, 'h4', 'enroll', NOW() + interval '1 hour'); \
             INSERT INTO server_certificates (id, server_id, serial, not_before, not_after) VALUES \
             (gen_random_uuid(), '{web}', 's1', NOW(), NOW() + interval '1 day'), \
             (gen_random_uuid(), '{db}', 's2', NOW(), NOW() + interval '1 day')"
        ))
        .await
        .expect("plant the legacy rows");

    // the premise: the one statement alone is refused by the foreign key and deletes nothing
    let before = whole_database(&client).await;
    let blocked = client.execute(crate::DELETE_SERVER_SQL, &[&web]).await;
    let message = format!(
        "{:?}",
        blocked.expect_err("the legacy foreign key blocks the row")
    );
    assert!(
        message.contains("enrollment_otps_servers_server_id") || message.contains("23503"),
        "{message}"
    );
    assert_eq!(
        whole_database(&client).await,
        before,
        "a failed statement changes nothing"
    );

    let legacy_rows =
        "SELECT coalesce(string_agg(otp_hash, ',' ORDER BY otp_hash), '') FROM enrollment_otps";
    assert_eq!(scalar(&built, legacy_rows).await, "h1,h2,h3,h4");
    let deleted = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(deleted.text(), "");
    assert_eq!(
        scalar(&built, legacy_rows).await,
        "h3,h4",
        "the server's legacy rows went, the other server's and the cluster-level row stay"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT string_agg(serial, ',') FROM server_certificates"
        )
        .await,
        "s2",
        "the certificate of the server went by cascade"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE id = '{server_id}'"
        )
        .await,
        "0"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}'"
        )
        .await,
        "0",
        "the unified code went with the one statement"
    );
    // a refused call (not found) runs no legacy delete and writes nothing
    let after = whole_database(&client).await;
    let again = call(&built, Some(Who::Owner), "DELETE", SERVER, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.text());
    assert_eq!(whole_database(&client).await, after);
}

// ---- QA of VEZHA-68: a delete that meets another delete of the same row ----

/// Two deletes of the same row (a delete the guards let through after the row was already taken
/// by another, which is what a lost race looks like to the statement): the second WAITS for the
/// row lock of the first and, once the first commits, deletes nothing (0 rows, no error), so the
/// handler answers the 204 it always answered. The statements are the production constants run on
/// two probe connections, the first one inside an open transaction so that the overlap is certain.
/// A statement for an id nobody has is the same 0 rows and writes nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_that_meets_a_running_delete_of_the_same_row_waits_and_then_deletes_nothing() {
    use std::sync::Arc;
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let first = probe_client(&built, "vezha68-qa-first").await;
    let second = Arc::new(probe_client(&built, "vezha68-qa-second").await);
    plant_unrelated_otps(&first, &built).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let (web, cluster_c) = (fixture.id("server_id"), fixture.id("empty_cluster_id"));

    // an id nobody has: 0 rows, no error, nothing written (the server that is gone between the
    // guard and the statement)
    let nobody = uuid::Uuid::parse_str("00000000-0000-4000-8000-00000000dead").unwrap();
    let before = whole_database(&first).await;
    assert_eq!(
        first
            .execute(crate::DELETE_SERVER_SQL, &[&nobody])
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        first
            .execute(crate::DELETE_CLUSTER_SQL, &[&nobody])
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        whole_database(&first).await,
        before,
        "an unknown id writes nothing"
    );

    let codes: i64 = scalar(&built, "SELECT count(*)::text FROM otps")
        .await
        .parse()
        .unwrap();
    // the incidents that are neither the server's nor the cluster's own survive both deletes
    let surviving_incidents = scalar(
        &built,
        "SELECT count(*)::text FROM incidents WHERE server_id IS DISTINCT FROM '{server_id}' AND cluster_id <> '{empty_cluster_id}'",
    )
    .await;
    for (sql, row, what) in [
        (crate::DELETE_SERVER_SQL, web, "server"),
        (crate::DELETE_CLUSTER_SQL, cluster_c, "cluster"),
    ] {
        first.batch_execute("BEGIN").await.unwrap();
        assert_eq!(
            first.execute(sql, &[&row]).await.unwrap(),
            1,
            "{what}: the first"
        );
        let waiting = {
            let second = second.clone();
            tokio::spawn(async move { second.execute(sql, &[&row]).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(
            !waiting.is_finished(),
            "{what}: the second waits for the first"
        );
        first.batch_execute("COMMIT").await.unwrap();
        let rows = tokio::time::timeout(std::time::Duration::from_secs(20), waiting)
            .await
            .expect("the second finishes once the first committed")
            .unwrap()
            .expect("the second is not an error (no deadlock, no foreign-key failure)");
        assert_eq!(rows, 0, "{what}: the second finds nothing to delete");
    }
    // the end state is that of ONE delete of each: both rows and their codes gone, nothing else
    assert_eq!(
        scalar(
            &built,
            "SELECT ((SELECT count(*) FROM servers WHERE id = '{server_id}') + (SELECT count(*) FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server_id}') + (SELECT count(*) FROM incidents WHERE server_id = '{server_id}') + (SELECT count(*) FROM clusters WHERE id = '{empty_cluster_id}') + (SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}'))::text"
        )
        .await,
        "0"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT ((SELECT count(*) FROM servers) || '/' || (SELECT count(*) FROM clusters) || '/' || (SELECT count(*) FROM incidents))"
        )
        .await,
        format!("2/2/{surviving_incidents}"),
        "the other servers, clusters and incidents"
    );
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM otps").await,
        (codes - 2).to_string(),
        "exactly the two codes went"
    );
}

/// The same through the real routes: two deletes of one server (and of one cluster) sent at once
/// end as one 204 and one 204 or 404, never a 500, and the codes are gone.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_deletes_of_one_server_or_one_cluster_at_once_never_end_in_a_500() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let client = probe_client(&built, "vezha68-qa-parallel").await;
    plant_unrelated_otps(&client, &built).await;
    let cluster_c = "/api/clusters/{empty_cluster_id}";
    for path in [SERVER, cluster_c] {
        let (a, b) = tokio::join!(
            call(&built, Some(Who::Owner), "DELETE", path, None),
            call(&built, Some(Who::Owner), "DELETE", path, None)
        );
        let mut statuses = [a.status.as_u16(), b.status.as_u16()];
        statuses.sort_unstable();
        assert!(
            statuses == [204, 204] || statuses == [204, 404],
            "{path}: {statuses:?} ({} / {})",
            a.text(),
            b.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM otps WHERE (otp_type = 'server_reconnect' AND subject_id = '{server_id}') OR (otp_type = 'cluster_join' AND subject_id = '{empty_cluster_id}')"
        )
        .await,
        "0"
    );
}

/// VEZHA-75: `onlineServers` of the stats route, read as a Viewer.
async fn online_servers_vezha75(built: &Built) -> i64 {
    let answer = call(built, Some(Who::Viewer), "GET", STATS, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    answer.json()["onlineServers"]
        .as_i64()
        .unwrap_or_else(|| panic!("onlineServers is a number: {}", answer.text()))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn online_servers_is_the_unpaused_servers_seen_within_the_threshold_with_or_without_a_metrics_database()
 {
    // VEZHA-75 (orchestrator default, see rust-backend/TESTING.md; reworked by BERSERK fix batch 1):
    // `onlineServers` is the number of servers of the cluster that are not paused and whose
    // `last_seen_at` is newer than the cluster's `offline_threshold_seconds`, whether or not a
    // metrics database exists, and whatever THIS process's agent hub holds (in production the
    // agents connect to the ingress mode and the stats route is served by the business API, whose
    // hub is empty). Cluster A has web-01 (not paused, last_seen_at in the future in the fixture)
    // and db-01 (paused, never seen, ingest ignored); the Metrics environment holds recent
    // samples for BOTH (the old, metric-based count said 2).
    assert_clean_environment();
    let mut answers: Vec<(&str, Vec<i64>)> = Vec::new();
    for (label, env) in [
        ("no metrics database", Env::Plain),
        ("metrics database", Env::Metrics),
    ] {
        let built = build_database_app(&SUITE, env, &TestDirs::create()).await;
        let web = built
            .fixture
            .as_ref()
            .expect("a database app")
            .id("server_id");
        let mut seen = Vec::new();
        exec_sql(
            &built,
            "UPDATE clusters SET offline_threshold_seconds = 100 WHERE id = '{cluster_id}'",
        )
        .await;

        // the API's hub is empty in every step below
        assert!(!built.app.state.agent_hub.is_online(web).await);

        // fixture: web-01 seen, db-01 paused and never seen: 1
        seen.push(online_servers_vezha75(&built).await);

        // db-01 seen right now but still paused: 1
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NOW() WHERE id = '{db_server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        // db-01 un-paused: 2
        exec_sql(
            &built,
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{db_server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        // web-01 paused while seen: 1; un-paused: 2
        exec_sql(
            &built,
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);
        exec_sql(
            &built,
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        // the threshold (100 s here): seen 90 s ago counts, seen 110 s ago does not
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NOW() - interval '90 seconds' WHERE id = '{server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NOW() - interval '110 seconds' WHERE id = '{server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        // never seen (NULL) does not count: both servers
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{db_server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        // a fresh server of ANOTHER cluster does not count here
        exec_sql(
            &built,
            "UPDATE servers SET last_seen_at = NOW() WHERE id = '{other_server_id}'",
        )
        .await;
        seen.push(online_servers_vezha75(&built).await);

        assert_eq!(seen, vec![1, 1, 2, 1, 2, 2, 1, 0, 0], "{label}");
        answers.push((label, seen));
    }
    // the same rows give the same answers in both modes
    assert_eq!(answers[0].1, answers[1].1, "{answers:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn online_servers_counts_an_agent_connected_to_another_process_and_ignores_the_local_hub() {
    // BERSERK fix batch 1 (VEZHA-75 TL BLOCKER): the agent hub is per process. In the production
    // stack the agents connect to MODE ingress and /api/clusters/{id}/stats is served by MODE
    // business-api, whose hub is empty. The agent is registered in ANOTHER hub than the API's
    // (its `last_seen_at` fresh, as the ingress writes it): the count is right. The old hub-based
    // count said 0 here.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let web = built
        .fixture
        .as_ref()
        .expect("a database app")
        .id("server_id");
    let ingress_hub = crate::grpc_modes::AgentHub::new();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let generation = ingress_hub.register(web, tx).await.generation;
    assert!(ingress_hub.is_online(web).await);
    assert!(!built.app.state.agent_hub.is_online(web).await);
    exec_sql(
        &built,
        "UPDATE servers SET last_seen_at = NOW() WHERE id = '{server_id}'",
    )
    .await;
    assert_eq!(online_servers_vezha75(&built).await, 1);

    // the stream ended in the other process and the column went stale: not online any more
    assert!(ingress_hub.deregister_if_current(web, generation).await);
    exec_sql(
        &built,
        "UPDATE servers SET last_seen_at = NOW() - interval '1 day' WHERE id = '{server_id}'",
    )
    .await;
    assert_eq!(online_servers_vezha75(&built).await, 0);

    // a registration in the API's own hub does not make a stale server online: the column is
    // the truth
    let (tx_local, _rx_local) = tokio::sync::mpsc::channel(4);
    built.app.state.agent_hub.register(web, tx_local).await;
    assert_eq!(online_servers_vezha75(&built).await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_other_stats_fields_do_not_depend_on_the_online_servers() {
    // VEZHA-75: only onlineServers changed; the other counters keep counting rows.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = call(&built, Some(Who::Viewer), "GET", STATS, None)
        .await
        .json();
    exec_sql(
        &built,
        "UPDATE servers SET last_seen_at = NOW() - interval '1 day' WHERE id = '{server_id}'",
    )
    .await;
    let after = call(&built, Some(Who::Viewer), "GET", STATS, None)
        .await
        .json();
    assert_eq!(before["onlineServers"], 1, "{before}");
    assert_eq!(after["onlineServers"], 0, "{after}");
    for key in ["totalServers", "activeIncidents", "unacknowledgedIncidents"] {
        assert_eq!(before[key], after[key], "{key}");
    }
    assert_eq!(after["totalServers"], 2, "{after}");
}
