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
        "the statements run with their errors ignored and neither table is in BUSINESS_SCHEMA_SQL; only the effect on the tables that exist is pinned",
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
        "POST .../servers/{id}/upgrade: Ed25519 signature sidecar (`/app/downloads/<file>.sig`)",
        "the path is the fixed /app/downloads (not configurable without a production change); the signature is empty in every case",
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
    // Tracker: umbrella VEZHA-65; defects VEZHA-66 (alias 500), 67 (licence
    // left deactivated on failure), 68 (otps rows left behind), 69 ({cluster_id}
    // ignored in the path), 70 (invitations), 71 (dropped response fields),
    // 73 (foreign licence: fixed, only the platform-admin exemption stays pinned), 74 (upgrade sidecar/500/debug text), 75 (stats and
    // metrics without a metrics DB), 76 (licence date gap).
    (
        "upgrade_agent_binary_not_installed / upgrade_agent_unsupported_os",
        "a missing agent binary answers 500 0x000D0006 (a state problem, not a server fault) and the unsupported-OS error leaks Rust debug text (`os=Some(\"freebsd\") arch=None`); the signature sidecar is read from the fixed /app/downloads (VEZHA-74)",
    ),
    (
        "stats_as_viewer / stats_counts_servers_online_from_the_metrics_database",
        "onlineServers is 1 without a metrics database (last_seen_at) and 2 with one (metric samples); a paused, ingest-ignored server counts as online; with a business DB but no metrics DB the metrics routes answer 200 empty (VEZHA-75)",
    ),
    // ---- looks like a bug ---------------------------------------------------
    (
        "update_server_empty_alias_clears_it",
        "BUG: PUT .../servers/{id} with {\"alias\":\"\"} (the UI's way to clear an alias) answers 500 0x00FF0002: the `alias = NULL` statement has 3 placeholders but the call binds 4 parameters, so Postgres refuses it. Clearing an alias has never worked through this route",
    ),
    (
        "assign_unknown_license_as_platform_admin_fails_after_deactivating_the_current_one",
        "POST .../license-assignments runs UPDATE (deactivate the active assignment) then INSERT without a transaction: for a platform admin (who is not subject to the licence-ownership check of VEZHA-73) a licenseId that does not exist fails the INSERT with 500 0x00FF0002 AFTER the server lost its active licence (ACTIVE assignments 1 -> 0). Should be 404/400 and atomic (VEZHA-67). Cluster owners and Admins no longer reach this: an unknown id is denied like a foreign one (404 0x00080039)",
    ),
    (
        "assign_a_licence_of_another_customer_as_platform_admin_is_accepted / matrix_post_license_assignment_of_another_customer",
        "a licence of another customer is refused for a cluster owner or Admin (404 0x00080039, VEZHA-73) but a platform admin may still attach ANY customer's licence to ANY server (201): the exemption is today's behaviour, kept on purpose and pinned; whether it is intended is a product question (a platform admin's own route, issue-license, always issues to the cluster owner)",
    ),
    (
        "delete_server_as_owner_cascades_to_its_dependents / delete_cluster_as_owner_cascades_to_its_dependents",
        "server delete runs several statements without a transaction (cluster delete is one check plus a single DELETE, the rest goes by foreign-key cascade); both leave the unified `otps` rows behind (VEZHA-68;otp_type server_reconnect / cluster_join keep pointing at a deleted subject; the legacy per-table OTP rows go by foreign-key cascade)",
    ),
    (
        "update_server_as_owner / pause_server_as_owner",
        "the UPDATE ... RETURNING column list omits last_ip, has_gui and the effective licence level, so the PUT / pause responses show lastIp null, no hasGui and effectiveLicenseLevel null for a server whose GET shows them",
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
        "get_server_access_follows_the_servers_cluster_not_the_path / delete_server_through_another_clusters_path_works_if_the_servers_cluster_allows_it / get_server_of_a_cluster_the_caller_cannot_access_is_denied",
        "every server route ignores {cluster_id} in the path: access is decided by the server's own cluster, so /clusters/B/servers/<server of A> works for someone who may access A, and the URL cannot be used to scope an authorisation or an audit entry",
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
        "(no case can reach it) 0x00020014, 0x0002002B, 0x00020043, 0x00020016",
        "dead branches: 'cannot grant/assign a role higher than own' can never fire (callers are Owner-rank or Admin, and Owner is not a valid role to grant); 0x00020016 'invitation already pending' needs a unique index that BUSINESS_SCHEMA_SQL does not create (add_member_duplicate_invitation_is_accepted stores a second row)",
    ),
    (
        "an_invitation_is_never_accepted_when_the_invited_person_signs_in",
        "invitations are only created, listed, re-roled and cancelled: nothing turns a pending invitation into a membership when the invited person signs up or in, and no mail is sent; the invitation list grows with duplicates (add_member_duplicate_invitation_is_accepted)",
    ),
    // ---- validation and shape ----------------------------------------------
    (
        "create_cluster_empty_name_and_negative_threshold_are_accepted / update_cluster_*",
        "no validation of cluster name (empty accepted) or offlineThresholdSeconds (negative accepted) on create or update",
    ),
    (
        "create_cluster_bad_body_is_rejected_before_authentication / create_cluster_missing_name",
        "body extractors run before the handler's authentication: an anonymous request with a malformed body gets the framework's text/plain 4xx, not the JSON 401; extractor errors are text/plain, not the {code,error} envelope",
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
        case("add_member_duplicate_invitation_is_accepted", "POST", MEMBERS)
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
            "get_server_access_follows_the_servers_cluster_not_the_path",
            "GET",
            "/api/clusters/{other_cluster_id}/servers/{server_id}",
        )
        .bearer_of(Owner)
        .shared_db(),
        case(
            "get_server_of_a_cluster_the_caller_cannot_access_is_denied",
            "GET",
            "/api/clusters/{cluster_id}/servers/{other_server_id}",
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
            "delete_server_through_another_clusters_path_works_if_the_servers_cluster_allows_it",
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
        // The platform admin is not asked whose licence it is, so for them an unknown
        // id still reaches the INSERT after the active assignment was closed (VEZHA-67).
        case(
            "assign_unknown_license_as_platform_admin_fails_after_deactivating_the_current_one",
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
async fn a_join_otp_is_a_fresh_six_digit_code_stored_in_both_tables_for_ten_minutes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for _ in 0..2 {
        let response = call(&built, Some(Who::Owner), "POST", GENERATE_OTP, None).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let body = response.json();
        let otp = body["otp"].as_str().expect("otp").to_string();
        assert_eq!(otp.len(), 6, "{otp}");
        assert!(otp.chars().all(|c| c.is_ascii_digit()), "{otp}");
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
fn handler_source(name: &str, next: &str) -> &'static str {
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
        let source = handler_source(name, next);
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
}

const GRPC_MODES_SOURCE: &str = include_str!("grpc_modes.rs");

/// The log sites of a `tokio_postgres` error (VEZHA-229 TL): none prints the error's `Debug` form
/// (`?err`), which carries the DETAIL of a constraint failure (the failing row, a one-time code
/// included); each goes through `error_chain`, and `error_chain` itself never reads the detail, the
/// hint or the context. A new log site of a database error belongs in this list.
#[test]
fn the_log_sites_of_a_database_error_use_error_chain_and_never_the_debug_form() {
    let main = main_production_source();
    let grpc = &GRPC_MODES_SOURCE[..GRPC_MODES_SOURCE
        .find("\n#[cfg(test)]")
        .expect("grpc_modes.rs ends with its test modules")];
    let sites: [(&str, &str); 8] = [
        (main, "\"db error looking up server\""),
        (main, "\"cluster membership lookup failed\""),
        (
            main,
            "\"account status lookup failed; refusing the request\"",
        ),
        (main, "\"postgres connection task ended with error\""),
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
                crate::grpc_modes::validate_join_otp(probe, subject_id, &code).await
            } else {
                crate::grpc_modes::validate_reconnect_otp(probe, subject_id, &code).await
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
            crate::grpc_modes::validate_join_otp(&self.probe, self.subject_id, code).await
        } else {
            crate::grpc_modes::validate_reconnect_otp(&self.probe, self.subject_id, code).await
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

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_invitation_is_never_accepted_when_the_invited_person_signs_in() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let invited = call(
        &built,
        Some(Who::Owner),
        "POST",
        MEMBERS,
        Some(r#"{"email":"new.person@vezha.test","role":"Admin"}"#),
    )
    .await;
    assert_eq!(invited.json()["invited"], true);

    // The invited person signs in for the first time (the API creates the
    // app_users row from the token) and looks for the cluster.
    let token = built
        .app
        .stub
        .mint(&TokenSpec::user("new.person@vezha.test"));
    let clusters = built
        .app
        .fetch(
            TestRequest::new("GET", "/api/clusters")
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(clusters.status, StatusCode::OK, "{}", clusters.text());
    assert_eq!(
        clusters.json(),
        serde_json::json!([]),
        "no membership appeared"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_invitations WHERE email = 'new.person@vezha.test'"
        )
        .await,
        "1",
        "the invitation is still pending"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM app_users WHERE email = 'new.person@vezha.test'"
        )
        .await,
        "1",
        "the user exists now"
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
    // say whether the id exists (VEZHA-73). A platform admin is exempt and keeps
    // the 500 of VEZHA-67 (pinned by its own snapshot case).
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

fn is_six_digits(otp: &str) -> bool {
    otp.len() == 6 && otp.chars().all(|c| c.is_ascii_digit())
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
            assert!(is_six_digits(&otp), "{otp}");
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
    // `reconnect-otp` ignores the {cluster_id} of its path (see PINNED_QUESTIONABLE): the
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
    let web_through_b = "/api/clusters/{other_cluster_id}/servers/{server_id}/reconnect-otp";
    let b_through_a = "/api/clusters/{cluster_id}/servers/{other_server_id}/reconnect-otp";
    let before = all_otps(&built).await;
    let refused = call(&built, Some(Who::Viewer), "POST", web_through_b, None).await;
    assert_eq!(
        denial_of(&refused),
        refusal(
            StatusCode::FORBIDDEN,
            OtpRoute::Reconnect.role_denial(false)
        ),
        "a Viewer of A with B in the path"
    );
    assert_eq!(all_otps(&built).await, before);
    // the Admin of A is no member of B: B's server stays closed through A's path
    let outsider = call(&built, Some(Who::ClusterAdmin), "POST", b_through_a, None).await;
    assert_eq!(
        denial_of(&outsider),
        refusal(
            StatusCode::FORBIDDEN,
            OtpRoute::Reconnect.outsider_denial(false)
        ),
        "an Admin of A, outsider of B, with A in the path"
    );
    assert_eq!(all_otps(&built).await, before);
    // the Viewer, an Admin of B, mints for B's server, whichever cluster the path names
    let allowed = call(&built, Some(Who::Viewer), "POST", b_through_a, None).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());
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
                assert!(is_six_digits(&otp), "{otp}");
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
