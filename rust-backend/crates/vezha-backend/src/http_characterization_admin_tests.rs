//! HTTP characterization suite 3: platform admin (VEZHA-46).
//!
//! Pins what the business-api router answers TODAY for the `/api/platform-admin/*`
//! routes - status, selected headers, body, error code, and (for writes) the
//! database state left behind and the calls made to the identity provider's
//! admin API - so that the refactor (VEZHA-30/37) fails a test with a readable
//! diff when anything changes. Nothing here says the behaviour is right: what
//! looks wrong is left alone and listed in [`PINNED_QUESTIONABLE`], so fixing
//! it later flips a snapshot on purpose. The case DSL, the runner and the guards
//! are `characterization`; the database world is [`seed`] (the cluster fixture
//! of suite 2 plus geo blocks, more licences and a second platform admin).
//!
//! # Scope (the in-scope predicate is [`in_scope`])
//!
//! Every `/api/platform-admin/*` route except the dashboard (31 routes):
//!
//! * users: `GET users`, `PUT users/{id}/license|pause|ip-policy|role`
//! * `GET clusters`, `GET servers`, `GET servers/disk-usage`,
//!   `PUT servers/{id}/block|unblock|ip-stick-mode`,
//!   `GET servers/{id}/license-assignments`, `POST servers/{id}/issue-license`,
//!   `POST servers/{id}/clear-metrics`
//! * customers: `GET customers`, `GET customers/{id}/licenses`,
//!   `POST customers/{id}/block|unblock`, `DELETE customers/{id}`
//! * licences: `POST licenses`, `PUT licenses/{id}/pause|unpause|cancel`,
//!   `DELETE licenses/{id}`
//! * geo blocks: `GET geo-blocks/user/{id}`, `POST geo-blocks/by-user`,
//!   `DELETE geo-blocks/{id}`, `GET|POST global-geo-blocks`,
//!   `DELETE global-geo-blocks/{id}`
//! * `POST vacuum-metrics`
//!
//! Deliberately NOT here: `GET /api/platform-admin/dashboard`. It is a
//! WebSocket upgrade (`stream_admin_dashboard` takes a `WebSocketUpgrade`
//! extractor and streams a JSON snapshot every 3 s), not an SSE route and not a
//! request/response route; the streaming suite (suite 5, `streaming`,
//! VEZHA-48) owns it and records it over a real loopback socket.
//!
//! # What is recorded
//!
//! * **Cases** (`snapshots/platform_admin/<case>.snap`): one request, the
//!   status, headers and body; writes record `rows before -> after` of the
//!   tables they touch (the handlers run several statements WITHOUT a
//!   transaction, so what they leave behind is behaviour), and the customer
//!   block / unblock / delete cases record every call the backend made to the
//!   Keycloak ADMIN API. That API is the OIDC stub (`oidc_stub::AdminMode`): the
//!   backend's admin client is pointed at it by the same configuration the
//!   production client reads, the stub serves the master realm's token endpoint
//!   and `PUT|DELETE /admin/realms/{realm}/users/{id}`, and the snapshot lists
//!   method, path, bearer token and body of each call. Failure paths (the token
//!   endpoint or the user call answering 500, Keycloak answering 404, the
//!   provider becoming unreachable after the caller was authenticated) are
//!   pinned together with what stays behind in the database.
//! * **Matrices** (`matrix_<route>.snap`): every route against the actors
//!   anonymous / platform admin / cluster owner / cluster Admin / cluster Viewer
//!   / outsider / blocked / deleted. Read routes share one database; write
//!   routes run every cell on its own copy and the row shows which cells changed
//!   the database (customer matrices also count the Keycloak calls). Two
//!   in-memory sweeps run in every plain `cargo test`: every route against an
//!   anonymous and a plain user.
//! * Every route has at least one recorded success AND one denial (guard
//!   `every_route_has_a_recorded_success_and_denial`, which reads the snapshot
//!   files).
//!
//! # Determinism
//!
//! Ids are random per database and appear as `<owner>`, `<license-total>` ...
//! (named ids); timestamps, dates and the number of days a licence has left
//! are normalised (`snapshot::Normalizer`); every case that writes has its own
//! database. Bodies of licence creation always give `startDate`: without it the
//! start is "tomorrow" (still normalised to `<date>`, but the case would
//! describe a moving target). `VEZHA_TIMESCALE_RETENTION_DAYS` is NOT read by the
//! disk-usage handler any more (VEZHA-2 S3: it shows the 7 days the schema
//! applies, `disk_usage::RAW_RETENTION_DAYS`); `assert_clean_environment` still
//! fails the run when it is set, so a stale shell variable is noticed.
//!
//! # TimescaleDB
//!
//! The metrics database is the plain-Postgres stand-in of suite 2
//! (`cluster_fixture::seed_metrics`). Disk usage, clear-metrics and
//! vacuum-metrics are recorded as they behave against it (`hypertable_size`
//! does not exist there, so the handler's fallback to 0 is what is pinned);
//! storage behaviour is listed in [`UNCOVERED_BEHAVIOURS`] (VEZHA-31).

use axum::http::StatusCode;
use futures_util::FutureExt;
use futures_util::future::LocalBoxFuture;
use uuid::Uuid;

use super::characterization::{
    Actor, Built, Case, Db, Env, Fixture, Matrix, Suite, TestDirs, Tier, Who,
    assert_case_names_unique_and_snapshot_safe, assert_clean_environment,
    assert_every_case_has_a_recorded_snapshot, assert_every_route_has_a_database_tier_denial,
    assert_every_route_has_a_success_and_a_denial, assert_in_scope_routes_covered_or_listed,
    assert_no_orphan_snapshots, assert_reasons_documented, build_database_app,
    build_database_app_in_zone, build_memory_app, call, case, code_of, matrix,
    read_matrix as shared_read_matrix, run_suite, scalar, token_spec,
    write_matrix as own_write_matrix,
};
use super::cluster_fixture;
use super::connect_postgres;
use super::http_harness::{TestApp, TestRequest, next_client_ip};
use super::oidc_stub::{AdminHoldPoint, AdminMode, SeedUser, TokenSpec};
use super::pg_test_harness::{TestDb, wait_for_a_queued_statement};

mod qa_vezha1;
mod qa_vezha146;
mod qa_vezha193;
mod qa_vezha33;
mod qa_vezha80;
mod qa_vezha84;
mod qa_vezha88;
mod qa_vezha91;
mod s2_round2;
mod s2_vezha146;
mod s2_vezha80;
mod s2_vezha84;
mod s2_vezha88;
mod s2_vezha91;
mod vezha1_sort;
mod vezha82;

const SUITE_NAME: &str = "platform_admin";

/// In-scope routes that no case covers, as `("METHOD path", reason)`.
const UNCOVERED_ROUTES: &[(&str, &str)] = &[];

/// Branches of covered routes that are deliberately NOT characterised, with the
/// reason. Documentation only (nothing can enumerate branches).
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "GET /api/platform-admin/dashboard (WebSocket)",
        "not a request/response route: the handler takes a WebSocketUpgrade extractor and then streams a snapshot every 3 s; since VEZHA-48 it is owned and recorded by the streaming suite (`snapshots/streaming/`: 401 / 403 over a real socket, the first snapshot, the `?token=` query parameter, the 3 s cadence)",
    ),
    (
        "tracked, not exercised: pool connection held across two Keycloak calls (VEZHA-97, fixed: the connection is given back before the first call; proved by the parked-call tests, not by a snapshot)",
        "found by reading the code; they need fault injection or concurrency, so no snapshot backs them (the fail-open blocked/deleted check on a DB error, VEZHA-96, is fixed and proved by `auth_db_outage_tests.rs`; the dashboard accepting the token as ?token=, VEZHA-99, is fixed by VEZHA-143 and proved by tests of the streaming suite)",
    ),
    (
        "GET servers/disk-usage against TimescaleDB: hypertable_size, compression, chunk sizes",
        "needs the timescaledb extension (VEZHA-31); on the plain-Postgres stand-in `hypertable_size('metric_samples')` does not exist, the handler falls back to 0 and every actualBytes / estimatedBytes is 0 - that fallback is what is pinned, real storage sizes are not. The size arithmetic that follows (actualBytes = table size x the server's share of the rows; estimatedBytes = rows per second x retention seconds x bytes per row, with the span clamped to 1 s) multiplies by that 0, so a mutation of it cannot be seen; faking `hypertable_size` in the stand-in would fake the extension. The VEZHA_TIMESCALE_RETENTION_DAYS override is process-global and rejected by assert_clean_environment, so only the default 7 is pinned",
    ),
    (
        "POST servers/{id}/clear-metrics: background `VACUUM metric_samples`, hypertable chunk deletes, the 1-minute continuous aggregate",
        "needs the timescaledb extension (VEZHA-31); the stand-in is a plain table, so the DELETE row counts are pinned but whether the continuous aggregate (metric_samples_1m) is invalidated, how chunks are dropped, and what the spawned VACUUM does are not; the VACUUM task is fire-and-forget and its result is never observable through the API",
    ),
    (
        "POST vacuum-metrics: `VACUUM FULL metric_samples` on a hypertable",
        "needs the timescaledb extension (VEZHA-31); only the immediate 202 of the FIRST call (and the 500 without a metrics database) is pinned by snapshots: the vacuum runs in a spawned task whose duration and ACCESS EXCLUSIVE lock are not observable through the API, and on a hypertable it works per chunk. The second answers (409 while a run is in flight, 429 right after one), the run bound and the logged / counted outcome are proved by `vacuum_route_tests.rs` and `vacuum_gate_tests.rs` (VEZHA-83)",
    ),
    (
        "Keycloak admin client with a service account (KEYCLOAK_SERVICE_CLIENT_ID / _SECRET)",
        "the test configuration uses the admin-user password grant (KEYCLOAK_ADMIN); the client_credentials branch of get_keycloak_admin_token builds a different token request (same endpoint family, realm instead of master) and is not exercised",
    ),
    (
        "Keycloak admin token reuse / expiry",
        "every block, unblock and delete asks for a fresh admin token (no cache); the stub's token never expires, so a refused token mid-request is not modelled beyond the 500 answers",
    ),
    (
        "user and customer updates: legacy `customers` / `users` mirror (ensure_legacy_user_row)",
        "only runs when both legacy tables exist; BUSINESS_SCHEMA_SQL creates neither, so the call is a no-op here and the legacy upsert is not pinned",
    ),
    (
        "in-memory authorisation of the platform admin routes beyond the sweeps",
        "without a business database `require_admin` trusts the token claim only; the sweeps pin anonymous 401 and plain-user 403 for every route and a few in-memory successes, the many 'DB required' answers are listed as one group in PINNED_QUESTIONABLE",
    ),
    (
        "pool exhaustion / database errors (500 0x00FF0002)",
        "needs fault injection into the connection pool; the foreign-key violation of a licence for an unknown customer and the unique violation of a duplicate global geo block are no longer 500s (VEZHA-92: 400 0x00080092 / 409 0x00080093, pinned by snapshots); every OTHER database error of those two inserts stays the 500, proved on real database errors by `platform_admin_error_mapping_tests.rs`",
    ),
    (
        "SMTP, Redis, NATS",
        "none of the platform admin handlers calls them: block / unblock / delete talk to the identity provider only, nothing is mailed or published",
    ),
];

/// Pinned behaviour that looks wrong. Snapshots record it as is; changing it is
/// a deliberate decision. Each entry names the snapshots that show it.
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    // ---- looks like a bug --------------------------------------------------
    (
        "delete_customer_keycloak_*_fails_and_the_row_stays_live / block_customer_keycloak_*_fails_and_the_row_stays_unblocked / unblock_customer_keycloak_*",
        "(VEZHA-80, an orchestrator default pending the owner's veto; TESTING.md 'Customer block / unblock / delete ask Keycloak first') block, unblock and delete now call Keycloak FIRST and write app_users only after it answered success: when Keycloak fails (token endpoint 500/401, user call 500, provider unreachable) the answer is the same 500 and the row is UNCHANGED, so a retry works and a failed delete can be retried until it completes. What is left: no transaction spans the two systems, so if the process dies between the Keycloak call and the write, Keycloak is ahead of the database and the retry brings the database along (a Keycloak 404 counts as success); the Keycloak call is made before the row is known to still be there at the write (a promotion to admin in that window is the 403 / 404 after the call). A Keycloak 404 is treated as success (the pool connection is not held across the Keycloak calls, VEZHA-97: proved by the parked-call tests below)",
    ),
    (
        "a_token_issued_before_a_role_change_still_decides_until_it_is_refreshed (dedicated test, no snapshot) / update_user_role_promotes_a_user",
        "(VEZHA-84, an orchestrator default pending the owner's veto; TESTING.md 'The platform-admin role is driven in Keycloak') PUT users/{id}/role now grants or removes the realm role in Keycloak and stores the flag only after that succeeded, so the change lasts. What is left: the platform-admin claim of a token is authoritative at every request, and an access token issued BEFORE the change still carries the old claim, so the user's requests with it flip the stored flag back (and a promoted user stays 403) until the user's token is refreshed (the access token lifetime of the realm); the customer list shows the flag of the last request in between",
    ),
    (
        "delete_license_ok_deactivates_its_server_assignment / pause_license_that_is_cancelled_is_a_conflict / cancel_license_ok / list_clusters_as_platform_admin",
        "licence state is still spread over columns, but the three inconsistencies VEZHA-86 reported are closed by DEFAULTS the TL chose (TESTING.md 'VEZHA-86: defaults chosen', the owner can overrule): delete now deactivates the server assignments in the same statement as cancel does (it still leaves is_active true, which the resolver does not read), pausing a cancelled licence is the 409 0x00080095 (a deleted one stays the 404, as for cancel), and GET clusters' activeLicenseCount counts only licences that are not paused, not cancelled and not deleted. What stays: pause does not deactivate the assignments (a paused licence is ignored by the resolver and comes back on un-pause) and a paused licence that is paused again is the 404 'not found or already paused', not an idempotent 200 (a concurrent double cancel can no longer overwrite the reason, VEZHA-98: the cancel is one conditional UPDATE, proved by the dedicated tests at the end of this file)",
    ),
    // ---- data and history left behind ---------------------------------------
    (
        "delete_customer_that_owns_clusters_leaves_them_behind / a_deleted_customers_clusters_are_refused_to_their_members_and_kept_for_a_platform_admin",
        "deleting a customer is a tombstone (deleted_at) that cascades nowhere: the owner's clusters, servers, licences, assignments, members and OTPs all stay (clusters 3 -> 3, servers 3 -> 3) and there is no transfer and no check that the customer owns anything (VEZHA-81, owner note: NO cascade, NO transfer). FLIPPED DELIBERATELY by VEZHA-81 (an orchestrator default pending the owner's veto, TESTING.md 'VEZHA-81'): the old pin 'the cluster keeps working for its members under an owner who can no longer sign in' is gone, the members (Admin, Manager, Viewer, grant holders) of a deleted owner's cluster are refused as non-members by the central membership resolution while a platform admin keeps full access and clearing deleted_at restores the access at once; the snapshot rows themselves (clusters 3 -> 3, servers 3 -> 3) are unchanged, the access change writes nothing",
    ),
    (
        "block_customer_ok / delete_customer_ok / create_license_ok / issue_license_ok / block_server_ok / update_user_role_promotes_a_user",
        "the platform-level admin writes leave no audit row (audit_log rows 3 -> 3 in block_customer_ok, delete_customer_ok, create_license_ok and update_user_role_promotes_a_user): audit_log is cluster-scoped (cluster_id NOT NULL) and these handlers have no cluster to write it under, so blocking or deleting a customer, creating a licence or changing a role is recorded in no audit table (VEZHA-82 slice B, an owner design choice); the server-scoped writes are audited since VEZHA-82 slice A (block, unblock, ip-stick-mode, issue-license and a platform admin's license-assignments write one row each under the server's cluster: audit_log rows 3 -> 4 in issue_license_ok and block_server_ok; proved in full by the vezha82 tests), and clear-metrics writes a ServerMetricsClear row since VEZHA-90",
    ),
    (
        "block_another_platform_admin_is_refused / delete_another_platform_admin_is_refused / block_customer_cannot_block_yourself / delete_customer_cannot_delete_yourself",
        "a platform admin cannot block, delete or change the role of ANOTHER platform admin: 403 0x00080042, nothing changes, no Keycloak call (VEZHA-88, an orchestrator default pending owner veto, see TESTING.md); self-block / self-delete / self-demotion keep their 400s, unblocking another admin stays allowed (recovery), the same actions on non-admin users are unchanged. The ticket's old pin ('any platform admin can block or delete another platform admin') flipped deliberately",
    ),
    (
        "block_customer_keeps_blocked_at_of_a_blocked_customer",
        "blocking an already blocked customer keeps the time of the first block (VEZHA-89: the UPDATE keeps an existing blocked_at, the case's probe shows the fixture user's original 2025-01-01 still there, 1 -> 1) but still repeats the Keycloak calls (admin token + disable), as for a first block: the response and the Keycloak traffic are deliberately unchanged, only the stored time is kept",
    ),
    (
        "clear_metrics_ok / clear_metrics_of_a_server_without_samples",
        "POST servers/{id}/clear-metrics deletes a customer's metric history with no confirmation, then spawns a plain VACUUM on the shared connection whose result nobody sees (VEZHA-83); since VEZHA-90 the id must be the UUID of an existing server (400 / 404 like the sibling routes, nothing is deleted otherwise) and a successful clear writes one ServerMetricsClear audit row (proved by dedicated tests, not by these snapshots)",
    ),
    (
        "vacuum_metrics_is_accepted",
        "only the immediate 202 of a first call (and the 500 without a metrics database) is proven by snapshots (every case and matrix cell has a fresh app, hence a fresh gate). Since VEZHA-83 the run is single-flight (409 `0x0008003C` while one is in flight), not back to back (429 `0x0008003D` for 30 minutes after one ends), bounded (statement_timeout 10 minutes, lock_timeout 30 s) and its outcome is logged and counted: proved by `vacuum_route_tests.rs` / `vacuum_gate_tests.rs`, not by snapshots. Still CODE READING ONLY: that VACUUM FULL takes an ACCESS EXCLUSIVE lock on the table the agents ingest into and the charts read, for as long as it runs (observable only on a real hypertable, VEZHA-31); a non-blocking strategy is an owner decision (TESTING.md)",
    ),
    // ---- validation and shape ----------------------------------------------
    (
        "create_license_for_an_unknown_customer_is_a_bad_request / create_global_geo_block_duplicate_is_a_conflict / create_geo_block_duplicate_is_a_conflict",
        "database constraint violations were the 500 0x00FF0002 (VEZHA-92 fixed them): a licence for an unknown customer (foreign key of customer_id only) is the 400 0x00080092, a duplicate global geo block (unique level + code + type) and a duplicate per-user geo block (unique customer + level + code) are the 409 0x00080093, with fixed texts; an id in the BODY that names nothing is a 400 on both create routes (create_geo_block_by_user checks the user itself: 0x0008000D), where a path id is a 404 (OWNER DECISION in TESTING.md: whether a body reference should be a 404 too)",
    ),
    (
        "create_license_zero_months_ends_the_day_it_starts / create_license_for_a_blocked_customer_is_accepted",
        "durationMonths is validated only for a range since VEZHA-130 (0 to 1200, else 400 0x0008003A; 0 gives a licence that ends the day it starts; anything that is not an i32 is the extractor's text/plain 422) and there is no check of the customer's state (blocked and deleted customers can be given licences); the panic on a negative or huge durationMonths that VEZHA-79 reported was already fixed by VEZHA-130 (no pin recorded it any more), and VEZHA-79 pins every boundary value in every_boundary_of_a_licence_duration_is_answered_and_none_panics; CODE READING ONLY, no case omits startDate: the start date defaults to tomorrow, so a licence created without startDate is never active on the day it is made (VEZHA-92)",
    ),
    (
        "create_geo_block_for_a_deleted_user_is_accepted / delete_geo_block_of_another_customer_is_accepted_by_id_alone",
        "geo codes are validated since VEZHA-92 (the levels and codes the ingress can match: 400 0x00080094 otherwise, create_*_invalid_code / create_*_empty_code_is_a_bad_request), but a deleted user can still be given a block and DELETE geo-blocks/{id} takes the id alone, whoever owns the block (VEZHA-92 leaves both: OWNER DECISION 3 in TESTING.md)",
    ),
    (
        "block_server_unknown_id_is_not_found vs server_license_assignments_of_an_unknown_server_are_empty vs customer_licenses_of_an_unknown_customer_are_empty vs create_geo_block_unknown_user_is_a_bad_request",
        "an unknown id is answered 404 by every path route that acts on it (users, customers, licences, servers, geo blocks, clear-metrics; DELETE included, never 204) and 400 by the two create routes that take it in the body (licence 0x00080092, geo block 0x0008000D); the three LIST routes (server licence assignments, customer licences, geo blocks of a user) answer 200 [] for an unknown parent id: an OWNER DECISION in TESTING.md (VEZHA-92, the table is pinned by `the_unknown_id_table_of_the_platform_admin_routes`)",
    ),
    (
        "list_users_as_platform_admin / list_clusters_as_platform_admin / list_servers_as_platform_admin / list_customers_as_platform_admin",
        "fields that still never carry data, after VEZHA-93 populated what has exactly one authoritative source (GET users: `blockedAt`, added; GET clusters' servers[]: the active licence of GET servers (VEZHA-100), `lastSeenAt` was mapped since VEZHA-173 and web-01 shows it; GET servers: `activeSshSession` / `activeVncSession` from the hub's live sessions of that server, `false` in the snapshots because no snapshot case has a session, proved by `the_platform_admin_server_list_shows_the_live_terminal_and_vnc_sessions_of_a_server`): GET users' isInGracePeriod is always false and effectiveLicenseLevel always equals licenseLevel whatever licenseExpiresAt says (no live definition of either: OWNER DECISION, TESTING.md 'Platform-admin read models'); the customer list's activeSshSessions / activeVncSessions are still the constant 0 (a customer-level sum of the hub's per-node counts, not done by VEZHA-93); activeLicenseCount is the OWNER's count repeated on every cluster (VEZHA-86)",
    ),
    (
        "list_customers_invalid_dates_are_refused / list_customers_unknown_sort_field_falls_back_to_creation_time / list_customers_page_size_is_clamped_to_200",
        "the customer list silently ignores an unknown sortField or sortOrder and clamps pageSize (an unparsable from / to was ignored too until VEZHA-193, which made it a 400 like update_user_license does for an unparsable date); invalid page numbers are a text/plain 400 from the query extractor (VEZHA-94)",
    ),
    (
        "ip_stick_mode_bad_body_is_rejected_before_authentication / *_rejected_by_the_extractor / pause_user_snake_case_field_is_rejected",
        "body and query extractors run before the handler, and for a caller WITH a credential their refusals are text/plain, not the {code,error} envelope (also pinned for suite 2). FIXED for the anonymous caller by VEZHA-94 (layer auth_first.rs): an anonymous or invalid-token request with a malformed body or query gets the 401 of the route, the *_before_authentication snapshots were re-recorded as 401; a plain user (authenticated, not admin) on an admin route still gets the extractor's text, see TESTING.md",
    ),
    (
        "matrix_memory_plain_user_every_route / block_customer_in_memory_needs_a_database / create_license_in_memory_needs_a_database / cancel_license_in_memory_needs_a_database",
        "without a business database (a dev fallback) 'DB required' is a 500 for block / unblock / delete / licence create / pause / unpause / delete / issue and a 400 for cancel; the user and customer lists show only the caller (the one row the store holds); server and geo-block routes act on the in-memory store (unknown ids: 404 / 400) (VEZHA-95)",
    ),
];

/// Snapshots written by dedicated tests rather than by the case table: none.
const EXTRA_SNAPSHOTS: &[&str] = &[];

pub(crate) static SUITE: Suite = Suite {
    name: SUITE_NAME,
    in_scope,
    cases,
    matrices,
    seed,
    seed_metrics: Some(seed_metrics),
    metrics_note: "recent samples (and two 1-minute buckets) for server web-01 only: with one server the disk-usage rows cannot change order between runs",
    db_note: "database: disposable Postgres with the cluster fixture (9 users, clusters A/B/C, servers web-01/db-01/b-01) plus the platform admin additions (second admin, geo blocks, more licences, server app-01, extra assignments, three clusters for the viewer)",
    strict_coverage: true,
    uncovered_routes: UNCOVERED_ROUTES,
    uncovered_behaviours: UNCOVERED_BEHAVIOURS,
    pinned: PINNED_QUESTIONABLE,
    extra_snapshots: EXTRA_SNAPSHOTS,
};

/// The in-scope predicate: every `/api/platform-admin/*` route but the
/// dashboard WebSocket.
fn in_scope(path: &str) -> bool {
    path.starts_with("/api/platform-admin/") && path != "/api/platform-admin/dashboard"
}

#[test]
fn the_in_scope_predicate_selects_the_platform_admin_routes_but_the_dashboard() {
    for path in [
        "/api/platform-admin/users",
        "/api/platform-admin/users/{user_id}/role",
        "/api/platform-admin/servers/disk-usage",
        "/api/platform-admin/global-geo-blocks/{id}",
        "/api/platform-admin/vacuum-metrics",
    ] {
        assert!(in_scope(path), "{path}");
    }
    for path in [
        "/api/platform-admin/dashboard",
        "/api/clusters",
        "/api/auth/me",
        "/api/platform-admin",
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
fn every_route_has_a_recorded_database_tier_denial_of_an_authenticated_caller() {
    assert_every_route_has_a_database_tier_denial(&SUITE);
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

// ---- VEZHA-130: the customer list's page window never overflows ----------------------------------

/// `(query, page served, page size served)`: the clamps of `pagination::page_window` (page at
/// least 1, page size in 1..=200) and the largest values a `u32` query can carry.
const CUSTOMER_PAGE_WINDOWS: &[(&str, u64, u64)] = &[
    ("pageSize=1000000", 1, 200),
    ("pageSize=201", 1, 200),
    ("pageSize=200", 1, 200),
    ("pageSize=0", 1, 1),
    ("page=0&pageSize=2", 1, 2),
    ("page=2&pageSize=3", 2, 3),
    ("page=4294967295&pageSize=200", 4294967295, 200),
    ("page=4294967295&pageSize=4294967295", 4294967295, 200),
];

#[tokio::test]
async fn the_customer_list_without_a_database_does_not_overflow_the_skip() {
    // Without a database the page is cut with `skip((page - 1) * page_size)`: two u32s, which
    // overflowed (a panic in a debug build, a wrapped skip in a release build) for
    // `page=4294967295&pageSize=200`. Now the same window as the database path.
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let token = built.app.stub.mint(&token_spec(Who::Admin, None));
    for (query, page, size) in CUSTOMER_PAGE_WINDOWS {
        let request = TestRequest::new("GET", &format!("{CUSTOMERS}?{query}"))
            .client_ip(&next_client_ip())
            .bearer(&token);
        let response = built.app.fetch(request).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
        let body = response.json();
        assert_eq!(body["page"].as_u64(), Some(*page), "{query}");
        assert_eq!(body["pageSize"].as_u64(), Some(*size), "{query}");
        if *page > 2 {
            assert_eq!(body["items"], serde_json::json!([]), "{query}");
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_list_page_window_is_clamped_and_never_overflows() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let all = call(&built, Some(Who::Admin), "GET", CUSTOMERS, None).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    for (query, page, size) in CUSTOMER_PAGE_WINDOWS {
        let path = format!("{CUSTOMERS}?{query}");
        let response = call(&built, Some(Who::Admin), "GET", &path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{query}: {}",
            response.text()
        );
        let body = response.json();
        assert_eq!(body["page"].as_u64(), Some(*page), "{query}");
        assert_eq!(body["pageSize"].as_u64(), Some(*size), "{query}");
        assert_eq!(body["total"], all.json()["total"], "{query}");
        if *page > 2 {
            assert_eq!(body["items"], serde_json::json!([]), "{query}");
        }
    }
}

// ---------------------------------------------------------------------------
// The database world
// ---------------------------------------------------------------------------

/// `(id name for `{...}` templates, label shown in snapshots)` added to the
/// cluster fixture's names.
const NAMED: &[(&str, &str)] = &[
    ("second_admin_user_id", "second-admin"),
    ("geo_block_id", "geo-owner-de"),
    ("geo_block_2_id", "geo-owner-as"),
    ("other_geo_block_id", "geo-other"),
    ("global_geo_block_id", "global-ru"),
    ("global_geo_block_2_id", "global-as"),
    ("paused_license_id", "license-paused"),
    ("cancelled_license_id", "license-cancelled"),
    ("deleted_license_id", "license-deleted"),
    ("pending_server_id", "server-pending"),
    ("viewer_cluster_1_id", "viewer-cluster-1"),
    ("viewer_cluster_2_id", "viewer-cluster-2"),
    ("viewer_cluster_3_id", "viewer-cluster-3"),
    ("viewer_license_1_id", "license-viewer-1"),
    ("viewer_license_2_id", "license-viewer-2"),
    ("deleted_assignment_id", "assignment-deleted-license"),
    ("cancelled_assignment_id", "assignment-cancelled-license"),
    ("deactivated_assignment_id", "assignment-deactivated"),
    ("pending_assignment_id", "assignment-pending"),
];

/// The extra rows; `@name@` is replaced by the id of that name. Ordering
/// columns are made explicit (the suite-2 rows share one `NOW()` per
/// statement), so list orders never depend on ties.
const ADMIN_WORLD_SQL: &str = "
UPDATE app_users u SET created_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' + (r.n || ' hours')::interval
  FROM (SELECT id, row_number() OVER (ORDER BY created_at, email) AS n FROM app_users) r
  WHERE u.id = r.id;

UPDATE licenses SET created_at = NOW() - interval '10 hours' WHERE id = '@license_id@';
UPDATE licenses SET created_at = NOW() - interval '9 hours' WHERE id = '@spare_license_id@';
UPDATE licenses SET created_at = NOW() - interval '8 hours' WHERE id = '@foreign_license_id@';
UPDATE incidents SET created_at = NOW() - interval '2 hours' WHERE id = '@incident_id@';
UPDATE incidents SET created_at = NOW() - interval '1 hour' WHERE id = '@cluster_incident_id@';

INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id,
                      created_at, paused_at, pause_reason, is_active, cancelled_at, cancel_reason,
                      cancel_comment, deleted_at) VALUES
  ('@paused_license_id@', '@owner_user_id@', 'Level720', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@',
   NOW() - interval '7 hours', NOW() - interval '1 day', 'invoice overdue', true, NULL, NULL, NULL, NULL),
  ('@cancelled_license_id@', '@owner_user_id@', 'Free', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@',
   NOW() - interval '6 hours', NULL, NULL, false, NOW() - interval '2 days', 'Cancelled by admin', 'duplicate order', NULL),
  ('@deleted_license_id@', '@owner_user_id@', 'Level360', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@',
   NOW() - interval '5 hours', NULL, NULL, true, NULL, NULL, NULL, NOW() - interval '1 day');

-- A blocked user whose blocked_at is a fixed, old instant, so that a second block
-- (which must keep it, VEZHA-89) shows in a probe.
UPDATE app_users SET blocked_at = TIMESTAMPTZ '2025-01-01 00:00:00+00' WHERE id = '@blocked_user_id@';

-- Customer list orderings that differ per column (search `Sorting` finds exactly
-- these three): clusters viewer 3 > owner 2 > other-owner 1, servers owner 3 >
-- other-owner 1 > viewer 0, licences owner 4 > viewer 2 > other-owner 1, names
-- viewer < other-owner < owner, emails other-owner < owner < viewer.
UPDATE app_users SET name = 'Sorting Alpha' WHERE id = '@user_id@';
UPDATE app_users SET name = 'Sorting Bravo' WHERE id = '@other_owner_user_id@';
UPDATE app_users SET name = 'Sorting Charlie' WHERE id = '@owner_user_id@';
INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds, created_at) VALUES
  ('@viewer_cluster_1_id@', '@user_id@', 'viewer-cluster-1', 300, NOW() + interval '3 minutes'),
  ('@viewer_cluster_2_id@', '@user_id@', 'viewer-cluster-2', 300, NOW() + interval '4 minutes'),
  ('@viewer_cluster_3_id@', '@user_id@', 'viewer-cluster-3', 300, NOW() + interval '5 minutes');
INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, created_at) VALUES
  ('@viewer_license_1_id@', '@user_id@', 'Level360', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@', NOW() - interval '4 hours'),
  ('@viewer_license_2_id@', '@user_id@', 'Free', '2020-01-01', 12, '2099-12-31', '@platform_admin_user_id@', NOW() - interval '3 hours');

-- A fourth server (cluster C) and assignments that exercise every filter of the
-- active-licence rule of GET servers (VEZHA-100: the entitlement check's), and the order of GET license-assignments:
--   web-01  A1 Total (active, 2020) + A2 deleted licence (active, newer)  -> shows Total
--   db-01   assignment to the cancelled licence (is_active = false)       -> shows none
--   b-01    deactivated assignment to a valid licence                     -> shows none
--   app-01  assignment that starts in 2099 (pending)                      -> shows none (VEZHA-100)
INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode,
                     ip_stick_mode, agent_version, arch, created_at) VALUES
  ('@pending_server_id@', '@empty_cluster_id@', 'app-01', 'app-01.example.test', 'linux', '', false, 'Active',
   true, '0.8.30', 'x86_64', NOW() - interval '3 days');
INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at) VALUES
  ('@deleted_assignment_id@', '@server_id@', '@deleted_license_id@', '2021-01-01', NULL),
  ('@cancelled_assignment_id@', '@db_server_id@', '@cancelled_license_id@', '2020-06-01', NULL),
  ('@deactivated_assignment_id@', '@other_server_id@', '@foreign_license_id@', '2020-06-01', '2021-01-01'),
  ('@pending_assignment_id@', '@pending_server_id@', '@spare_license_id@', '2099-01-01', NULL);

INSERT INTO geo_blocks (id, customer_id, level, code, created_at) VALUES
  ('@geo_block_id@', '@owner_user_id@', 'Country', 'DE', NOW() - interval '2 hours'),
  ('@geo_block_2_id@', '@owner_user_id@', 'Continent', 'AS', NOW() - interval '1 hour'),
  ('@other_geo_block_id@', '@other_owner_user_id@', 'City', 'Berlin', NOW());

INSERT INTO global_geo_blocks (id, level, code, block_type, created_at) VALUES
  ('@global_geo_block_id@', 'Country', 'RU', 'Ingress', NOW() - interval '2 hours'),
  ('@global_geo_block_2_id@', 'Continent', 'AS', 'Total', NOW() - interval '1 hour');
";

/// The cluster fixture of suite 2 plus the rows above.
fn seed(db: &TestDb) -> LocalBoxFuture<'_, Fixture> {
    Box::pin(async move {
        let mut fixture = cluster_fixture::seed(db).await;
        let client = connect_postgres(db.url(), "admin-fixture")
            .await
            .expect("connect to the test database");
        let second_admin = SeedUser::new("root2@vezha.test").platform_admin();
        second_admin.insert(&client).await;

        for (name, label) in NAMED {
            let id = if *name == "second_admin_user_id" {
                second_admin.id
            } else {
                Uuid::new_v4()
            };
            fixture.ids.push(((*name).to_string(), id));
            fixture.labels.push((id, (*label).to_string()));
        }
        let mut sql = ADMIN_WORLD_SQL.to_string();
        for (name, id) in &fixture.ids {
            sql = sql.replace(&format!("@{name}@"), &id.to_string());
        }
        assert!(!sql.contains("_id@"), "an id placeholder was not replaced");
        client
            .batch_execute(&sql)
            .await
            .expect("seed the platform admin fixture");
        fixture
    })
}

/// The metrics stand-in of suite 2 with only the web server's samples left:
/// `disk-usage` groups by server id in hash order, and the ids are random per
/// run, so two servers would make its row order (and the snapshot) flip.
fn seed_metrics<'a>(db: &'a TestDb, fixture: &'a Fixture) -> LocalBoxFuture<'a, ()> {
    Box::pin(async move {
        cluster_fixture::seed_metrics(db, fixture).await;
        let client = connect_postgres(db.url(), "admin-metrics-stand-in")
            .await
            .expect("connect to the metrics stand-in");
        client
            .execute(
                "DELETE FROM metric_samples WHERE server_id = $1",
                &[&fixture.id("db_server_id").to_string()],
            )
            .await
            .expect("keep only the web server's samples");
    })
}

// ---------------------------------------------------------------------------
// Routes, bodies and probes
// ---------------------------------------------------------------------------

const USERS: &str = "/api/platform-admin/users";
const USER_LICENSE: &str = "/api/platform-admin/users/{user_id}/license";
const USER_PAUSE: &str = "/api/platform-admin/users/{user_id}/pause";
const USER_IP_POLICY: &str = "/api/platform-admin/users/{user_id}/ip-policy";
const USER_ROLE: &str = "/api/platform-admin/users/{user_id}/role";
const CLUSTERS: &str = "/api/platform-admin/clusters";
const SERVERS: &str = "/api/platform-admin/servers";
const DISK_USAGE: &str = "/api/platform-admin/servers/disk-usage";
const SERVER_BLOCK: &str = "/api/platform-admin/servers/{server_id}/block";
const SERVER_UNBLOCK: &str = "/api/platform-admin/servers/{server_id}/unblock";
const IP_STICK: &str = "/api/platform-admin/servers/{server_id}/ip-stick-mode";
const ASSIGNMENTS: &str = "/api/platform-admin/servers/{server_id}/license-assignments";
const ISSUE_LICENSE: &str = "/api/platform-admin/servers/{server_id}/issue-license";
const CLEAR_METRICS: &str = "/api/platform-admin/servers/{server_id}/clear-metrics";
const CUSTOMERS: &str = "/api/platform-admin/customers";
const CUSTOMER_LICENSES: &str = "/api/platform-admin/customers/{owner_user_id}/licenses";
const CUSTOMER_BLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/block";
const CUSTOMER_UNBLOCK: &str = "/api/platform-admin/customers/{blocked_user_id}/unblock";
const CUSTOMER: &str = "/api/platform-admin/customers/{outsider_user_id}";
const LICENSES: &str = "/api/platform-admin/licenses";
const LICENSE_PAUSE: &str = "/api/platform-admin/licenses/{license_id}/pause";
const LICENSE_UNPAUSE: &str = "/api/platform-admin/licenses/{paused_license_id}/unpause";
const LICENSE_CANCEL: &str = "/api/platform-admin/licenses/{license_id}/cancel";
const LICENSE: &str = "/api/platform-admin/licenses/{license_id}";
const GEO_BY_USER: &str = "/api/platform-admin/geo-blocks/user/{owner_user_id}";
const GEO_CREATE: &str = "/api/platform-admin/geo-blocks/by-user";
const GEO_DELETE: &str = "/api/platform-admin/geo-blocks/{geo_block_id}";
const GLOBAL_GEO: &str = "/api/platform-admin/global-geo-blocks";
const GLOBAL_GEO_DELETE: &str = "/api/platform-admin/global-geo-blocks/{global_geo_block_id}";
const VACUUM: &str = "/api/platform-admin/vacuum-metrics";

const LICENSE_BODY: &str =
    r#"{"licenseLevel":"Level360","licenseExpiresAt":"2030-01-01T00:00:00Z"}"#;
const PAUSE_BODY: &str = r#"{"paused":true}"#;
const IP_POLICY_BODY: &str = r#"{"ipMismatchPolicy":"Deny"}"#;
const ROLE_BODY: &str = r#"{"isPlatformAdmin":true}"#;
const STICK_BODY: &str = r#"{"enabled":false}"#;
const ISSUE_BODY: &str = r#"{"level":"Level720","startDate":"2020-01-01","endDate":"2120-01-01"}"#;
const CREATE_LICENSE_BODY: &str = r#"{"customerId":"{owner_user_id}","level":"Level360","durationMonths":1200,"startDate":"2020-01-01"}"#;
const PAUSE_LICENSE_BODY: &str = r#"{"reason":"invoice overdue"}"#;
const CANCEL_BODY: &str =
    r#"{"reason":"requested by the customer","comment":"moved to another provider"}"#;
const GEO_BODY: &str = r#"{"userId":"{user_id}","level":"Country","code":"FR"}"#;
const GLOBAL_GEO_BODY: &str = r#"{"level":"Country","code":"KP","blockType":"Ingress"}"#;

const P_ADMINS: (&str, &str) = (
    "app_users with is_admin",
    "SELECT count(*) FROM app_users WHERE is_admin",
);
const P_BLOCKED: (&str, &str) = (
    "blocked users",
    "SELECT count(*) FROM app_users WHERE blocked_at IS NOT NULL",
);
const P_DELETED: (&str, &str) = (
    "deleted users",
    "SELECT count(*) FROM app_users WHERE deleted_at IS NOT NULL",
);
/// The blocked fixture user's blocked_at is a fixed 2025-01-01 instant: 1 while
/// it is untouched (a block keeps it, VEZHA-89), 0 if a block overwrote it with now().
const P_BLOCKED_AT_KEPT: (&str, &str) = (
    "blocked user's blocked_at is still the original 2025-01-01",
    "SELECT count(*) FROM app_users WHERE id = '{blocked_user_id}' AND blocked_at = TIMESTAMPTZ '2025-01-01 00:00:00+00'",
);
const P_USERS: (&str, &str) = ("app_users rows", "SELECT count(*) FROM app_users");
const P_PAUSED_USERS: (&str, &str) = (
    "paused users",
    "SELECT count(*) FROM app_users WHERE platform_paused",
);
const P_PAUSED_SERVERS: (&str, &str) = (
    "platform-paused servers",
    "SELECT count(*) FROM servers WHERE platform_paused",
);
const P_STICKY_SERVERS: (&str, &str) = (
    "servers with ip_stick_mode",
    "SELECT count(*) FROM servers WHERE ip_stick_mode",
);
const P_LICENSES: (&str, &str) = ("licenses rows", "SELECT count(*) FROM licenses");
const P_LIVE_LICENSES: (&str, &str) = (
    "licenses not deleted",
    "SELECT count(*) FROM licenses WHERE deleted_at IS NULL",
);
const P_PAUSED_LICENSES: (&str, &str) = (
    "paused licenses",
    "SELECT count(*) FROM licenses WHERE paused_at IS NOT NULL AND deleted_at IS NULL",
);
const P_CANCELLED_LICENSES: (&str, &str) = (
    "cancelled licenses",
    "SELECT count(*) FROM licenses WHERE cancelled_at IS NOT NULL",
);
const P_ACTIVE_ASSIGNMENTS: (&str, &str) = (
    "active license assignments of server web",
    "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}' AND deactivated_at IS NULL",
);
const P_ASSIGNMENTS: (&str, &str) = (
    "license assignments of server web",
    "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}'",
);
const P_GEO: (&str, &str) = ("geo_blocks rows", "SELECT count(*) FROM geo_blocks");
const P_GLOBAL_GEO: (&str, &str) = (
    "global_geo_blocks rows",
    "SELECT count(*) FROM global_geo_blocks",
);
const P_CLUSTERS: (&str, &str) = ("clusters", "SELECT count(*) FROM clusters");
const P_SERVERS: (&str, &str) = ("servers", "SELECT count(*) FROM servers");
const P_OTPS: (&str, &str) = ("otps rows", "SELECT count(*) FROM otps");
const P_AUDIT: (&str, &str) = ("audit_log rows", "SELECT count(*) FROM audit_log");

/// The platform admin acts on someone else (the outsider) in the customer
/// matrices; these are the rows a customer block / unblock / delete touches.
const CUSTOMER_PROBES: &[(&str, &str)] = &[P_BLOCKED, P_DELETED];

const ADMIN_ACTORS: &[Actor] = &[
    Actor::Anonymous,
    Actor::As(Who::Admin),
    Actor::As(Who::Owner),
    Actor::As(Who::ClusterAdmin),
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
    ("GET", USERS, None),
    ("PUT", USER_LICENSE, Some(LICENSE_BODY)),
    ("PUT", USER_PAUSE, Some(PAUSE_BODY)),
    ("PUT", USER_IP_POLICY, Some(IP_POLICY_BODY)),
    ("PUT", USER_ROLE, Some(ROLE_BODY)),
    ("GET", CLUSTERS, None),
    ("GET", SERVERS, None),
    ("GET", DISK_USAGE, None),
    ("PUT", SERVER_BLOCK, None),
    ("PUT", SERVER_UNBLOCK, None),
    ("PUT", IP_STICK, Some(STICK_BODY)),
    ("GET", ASSIGNMENTS, None),
    ("POST", ISSUE_LICENSE, Some(ISSUE_BODY)),
    ("POST", CLEAR_METRICS, None),
    ("GET", CUSTOMERS, None),
    ("GET", CUSTOMER_LICENSES, None),
    ("POST", CUSTOMER_BLOCK, None),
    ("POST", CUSTOMER_UNBLOCK, None),
    ("DELETE", CUSTOMER, None),
    ("POST", LICENSES, Some(CREATE_LICENSE_BODY)),
    ("PUT", LICENSE_PAUSE, Some(PAUSE_LICENSE_BODY)),
    ("PUT", LICENSE_UNPAUSE, None),
    ("PUT", LICENSE_CANCEL, Some(CANCEL_BODY)),
    ("DELETE", LICENSE, None),
    ("GET", GEO_BY_USER, None),
    ("POST", GEO_CREATE, Some(GEO_BODY)),
    ("DELETE", GEO_DELETE, None),
    ("GET", GLOBAL_GEO, None),
    ("POST", GLOBAL_GEO, Some(GLOBAL_GEO_BODY)),
    ("DELETE", GLOBAL_GEO_DELETE, None),
    ("POST", VACUUM, None),
];

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

fn cases() -> Vec<Case> {
    let mut all = memory_cases();
    all.extend(database_cases());
    all
}

/// Cases that need no database: they run in every `cargo test`. Without a
/// business database `require_admin` only needs the `platform-admin` claim.
fn memory_cases() -> Vec<Case> {
    let admin = Who::Admin;
    vec![
        case("list_users_in_memory_lists_the_caller_only", "GET", USERS).bearer_of(admin),
        case("list_clusters_in_memory", "GET", CLUSTERS).bearer_of(admin),
        case(
            "list_clusters_in_memory_invalid_owner_id",
            "GET",
            "/api/platform-admin/clusters?ownerId=nope",
        )
        .bearer_of(admin),
        case("list_servers_in_memory", "GET", SERVERS).bearer_of(admin),
        case(
            "list_customers_in_memory_lists_the_caller_only",
            "GET",
            CUSTOMERS,
        )
        .bearer_of(admin),
        case(
            "customer_licenses_in_memory_are_empty",
            "GET",
            CUSTOMER_LICENSES,
        )
        .bearer_of(admin),
        case(
            "server_license_assignments_in_memory_are_empty",
            "GET",
            ASSIGNMENTS,
        )
        .bearer_of(admin),
        case("disk_usage_in_memory_is_empty", "GET", DISK_USAGE).bearer_of(admin),
        case(
            "update_user_license_in_memory_unknown_user",
            "PUT",
            USER_LICENSE,
        )
        .bearer_of(admin)
        .json(LICENSE_BODY),
        case("update_user_role_in_memory_unknown_user", "PUT", USER_ROLE)
            .bearer_of(admin)
            .json(ROLE_BODY),
        case("block_server_in_memory_unknown_server", "PUT", SERVER_BLOCK).bearer_of(admin),
        case("create_global_geo_block_in_memory", "POST", GLOBAL_GEO)
            .bearer_of(admin)
            .json(GLOBAL_GEO_BODY),
        case(
            "delete_global_geo_block_in_memory_unknown",
            "DELETE",
            GLOBAL_GEO_DELETE,
        )
        .bearer_of(admin),
        case(
            "create_geo_block_in_memory_unknown_user",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(admin)
        .json(GEO_BODY),
        case(
            "block_customer_in_memory_needs_a_database",
            "POST",
            CUSTOMER_BLOCK,
        )
        .bearer_of(admin)
        .kc(AdminMode::Ok),
        case(
            "create_license_in_memory_needs_a_database",
            "POST",
            LICENSES,
        )
        .bearer_of(admin)
        .json(CREATE_LICENSE_BODY),
        case(
            "cancel_license_in_memory_needs_a_database",
            "PUT",
            LICENSE_CANCEL,
        )
        .bearer_of(admin)
        .json(CANCEL_BODY),
        case(
            "clear_metrics_without_a_metrics_database",
            "POST",
            CLEAR_METRICS,
        )
        .bearer_of(admin),
        case("vacuum_metrics_without_a_metrics_database", "POST", VACUUM).bearer_of(admin),
        case("list_users_without_token", "GET", USERS),
        case("list_users_as_plain_user_is_denied", "GET", USERS).bearer_of(Who::User),
        case(
            "ip_stick_mode_bad_body_is_rejected_before_authentication",
            "PUT",
            IP_STICK,
        )
        .json("{}"),
        case(
            "create_global_geo_block_missing_field_is_rejected_by_the_extractor",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(admin)
        .json(r#"{"level":"Country"}"#),
    ]
}

/// Cases that need the disposable Postgres. A case that changes the database
/// has its own copy (`own_db`); the others share one.
fn database_cases() -> Vec<Case> {
    let mut all = Vec::new();
    all.extend(user_cases());
    all.extend(cluster_and_server_cases());
    all.extend(server_action_cases());
    all.extend(customer_cases());
    all.extend(license_cases());
    all.extend(geo_cases());
    all.extend(metrics_cases());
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

fn user_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET users ---------------------------------------------------
        case("list_users_as_platform_admin", "GET", USERS)
            .bearer_of(Admin)
            .shared_db(),
        case("list_users_as_cluster_owner_is_denied", "GET", USERS)
            .bearer_of(Owner)
            .shared_db(),
        case("list_users_as_blocked_platform_admin_is_denied", "GET", USERS)
            .bearer_of(Blocked)
            .shared_db(),
        // ---- PUT users/{id}/license --------------------------------------
        case("update_user_license_ok", "PUT", USER_LICENSE)
            .bearer_of(Admin)
            .json(LICENSE_BODY)
            .own_db()
            .probe(
                "users on Level360 until 2030",
                "SELECT count(*) FROM app_users WHERE id = '{user_id}' AND license_level = 'Level360' AND license_expires_at IS NOT NULL",
            ),
        case("update_user_license_without_expiry_clears_it", "PUT", USER_LICENSE)
            .bearer_of(Admin)
            .json(r#"{"licenseLevel":"Free"}"#)
            .own_db(),
        case("update_user_license_invalid_level", "PUT", USER_LICENSE)
            .bearer_of(Admin)
            .json(r#"{"licenseLevel":"Platinum"}"#)
            .shared_db(),
        case("update_user_license_invalid_expiry", "PUT", USER_LICENSE)
            .bearer_of(Admin)
            .json(r#"{"licenseLevel":"Total","licenseExpiresAt":"next year"}"#)
            .shared_db(),
        case("update_user_license_unknown_user", "PUT", "/api/platform-admin/users/00000000-0000-4000-8000-00000000dead/license")
            .bearer_of(Admin)
            .json(LICENSE_BODY)
            .shared_db(),
        case("update_user_license_invalid_uuid", "PUT", "/api/platform-admin/users/not-a-uuid/license")
            .bearer_of(Admin)
            .json(LICENSE_BODY)
            .shared_db(),
        case("update_user_license_of_a_deleted_user_is_not_found", "PUT", "/api/platform-admin/users/{deleted_user_id}/license")
            .bearer_of(Admin)
            .json(LICENSE_BODY)
            .own_db()
            .probe(P_DELETED.0, P_DELETED.1),
        case("update_user_license_as_cluster_owner_is_denied", "PUT", USER_LICENSE)
            .bearer_of(Owner)
            .json(LICENSE_BODY)
            .shared_db(),
        // ---- PUT users/{id}/pause ----------------------------------------
        case("pause_user_ok", "PUT", USER_PAUSE)
            .bearer_of(Admin)
            .json(PAUSE_BODY)
            .own_db()
            .probe(P_PAUSED_USERS.0, P_PAUSED_USERS.1),
        case("unpause_user_ok", "PUT", USER_PAUSE)
            .bearer_of(Admin)
            .json(r#"{"paused":false}"#)
            .own_db()
            .probe(P_PAUSED_USERS.0, P_PAUSED_USERS.1),
        case("pause_user_unknown_user", "PUT", "/api/platform-admin/users/00000000-0000-4000-8000-00000000dead/pause")
            .bearer_of(Admin)
            .json(PAUSE_BODY)
            .shared_db(),
        case("pause_user_snake_case_field_is_rejected", "PUT", USER_PAUSE)
            .bearer_of(Admin)
            .json(r#"{"is_paused":true}"#)
            .shared_db(),
        case("pause_user_as_outsider_is_denied", "PUT", USER_PAUSE)
            .bearer_of(Outsider)
            .json(PAUSE_BODY)
            .shared_db()
            .probe(P_PAUSED_USERS.0, P_PAUSED_USERS.1),
        // ---- PUT users/{id}/ip-policy ------------------------------------
        case("update_user_ip_policy_ok", "PUT", USER_IP_POLICY)
            .bearer_of(Admin)
            .json(IP_POLICY_BODY)
            .own_db()
            .probe(
                "users with policy Deny",
                "SELECT count(*) FROM app_users WHERE ip_mismatch_policy = 'Deny'",
            ),
        case("update_user_ip_policy_invalid_value", "PUT", USER_IP_POLICY)
            .bearer_of(Admin)
            .json(r#"{"ipMismatchPolicy":"deny"}"#)
            .shared_db(),
        case("update_user_ip_policy_unknown_user", "PUT", "/api/platform-admin/users/00000000-0000-4000-8000-00000000dead/ip-policy")
            .bearer_of(Admin)
            .json(IP_POLICY_BODY)
            .shared_db(),
        case("update_user_ip_policy_as_viewer_is_denied", "PUT", USER_IP_POLICY)
            .bearer_of(Viewer)
            .json(IP_POLICY_BODY)
            .shared_db(),
        // ---- PUT users/{id}/role -----------------------------------------
        // (VEZHA-84) the role is changed in Keycloak FIRST: the snapshots show the calls
        case("update_user_role_promotes_a_user", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_ADMINS, P_AUDIT]),
        case("update_user_role_removes_the_role_of_a_user", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(r#"{"isPlatformAdmin":false}"#)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_demotes_another_platform_admin_is_refused", "PUT", "/api/platform-admin/users/{second_admin_user_id}/role")
            .bearer_of(Admin)
            .json(r#"{"isPlatformAdmin":false}"#)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_re_promoting_another_platform_admin_is_refused", "PUT", "/api/platform-admin/users/{second_admin_user_id}/role")
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_cannot_demote_yourself", "PUT", "/api/platform-admin/users/{platform_admin_user_id}/role")
            .bearer_of(Admin)
            .json(r#"{"isPlatformAdmin":false}"#)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_re_promoting_yourself_is_accepted", "PUT", "/api/platform-admin/users/{platform_admin_user_id}/role")
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_promotes_a_blocked_user", "PUT", "/api/platform-admin/users/{blocked_user_id}/role")
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_unknown_user", "PUT", "/api/platform-admin/users/00000000-0000-4000-8000-00000000dead/role")
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .shared_db(),
        case("update_user_role_as_cluster_owner_is_denied", "PUT", USER_ROLE)
            .bearer_of(Owner)
            .json(ROLE_BODY)
            .kc(AdminMode::Ok)
            .shared_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        // (VEZHA-84) every identity-provider failure answers and stores NOTHING (admins 2 -> 2)
        case("update_user_role_keycloak_token_endpoint_fails_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::TokenStatus(500))
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_keycloak_refuses_the_admin_credentials_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::TokenStatus(401))
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_keycloak_role_lookup_fails_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::UsersStatus(500))
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_keycloak_role_mapping_fails_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::RoleMappingStatus(500))
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_keycloak_does_not_know_the_user_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::RoleMappingStatus(404))
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
        case("update_user_role_keycloak_is_unreachable_and_nothing_is_stored", "PUT", USER_ROLE)
            .bearer_of(Admin)
            .json(ROLE_BODY)
            .kc(AdminMode::Unreachable)
            .own_db()
            .probe(P_ADMINS.0, P_ADMINS.1),
    ]
}

fn cluster_and_server_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET clusters ------------------------------------------------
        case("list_clusters_as_platform_admin", "GET", CLUSTERS)
            .bearer_of(Admin)
            .shared_db(),
        case(
            "list_clusters_filtered_by_owner",
            "GET",
            "/api/platform-admin/clusters?ownerId={other_owner_user_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        // the owner has a cancelled, a paused and a deleted licence next to two
        // active ones: only the in-force ones (is_active, not paused, not cancelled,
        // not deleted; VEZHA-86) are counted (the
        // owner-filtered query is a second copy of the SQL)
        case(
            "list_clusters_filtered_by_an_owner_with_inactive_licences",
            "GET",
            "/api/platform-admin/clusters?ownerId={owner_user_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "list_clusters_of_an_owner_without_clusters",
            "GET",
            "/api/platform-admin/clusters?ownerId={outsider_user_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "list_clusters_invalid_owner_id",
            "GET",
            "/api/platform-admin/clusters?ownerId=nope",
        )
        .bearer_of(Admin)
        .shared_db(),
        case("list_clusters_as_cluster_owner_is_denied", "GET", CLUSTERS)
            .bearer_of(Owner)
            .shared_db(),
        // ---- GET servers -------------------------------------------------
        case("list_servers_as_platform_admin", "GET", SERVERS)
            .bearer_of(Admin)
            .shared_db(),
        case(
            "list_servers_filtered_by_cluster",
            "GET",
            "/api/platform-admin/servers?clusterId={other_cluster_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "list_servers_filtered_by_owner",
            "GET",
            "/api/platform-admin/servers?ownerId={owner_user_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "list_servers_filtered_by_owner_and_a_cluster_of_someone_else",
            "GET",
            "/api/platform-admin/servers?ownerId={owner_user_id}&clusterId={other_cluster_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "list_servers_invalid_cluster_id",
            "GET",
            "/api/platform-admin/servers?clusterId=nope",
        )
        .bearer_of(Admin)
        .shared_db(),
        case("list_servers_as_cluster_admin_is_denied", "GET", SERVERS)
            .bearer_of(ClusterAdmin)
            .shared_db(),
        // ---- GET servers/{id}/license-assignments -------------------------
        case(
            "server_license_assignments_as_platform_admin",
            "GET",
            ASSIGNMENTS,
        )
        .bearer_of(Admin)
        .shared_db(),
        // web-01 (above) has two assignments, the newer one pointing at a deleted
        // licence; db-01 an active assignment of a cancelled licence; app-01 one
        // that starts in 2099; b-01 one that was deactivated
        case(
            "server_license_assignments_of_a_server_with_a_cancelled_licence",
            "GET",
            "/api/platform-admin/servers/{db_server_id}/license-assignments",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "server_license_assignments_with_a_pending_assignment",
            "GET",
            "/api/platform-admin/servers/{pending_server_id}/license-assignments",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "server_license_assignments_with_a_deactivated_assignment",
            "GET",
            "/api/platform-admin/servers/{other_server_id}/license-assignments",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "server_license_assignments_of_an_unknown_server_are_empty",
            "GET",
            "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/license-assignments",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "server_license_assignments_invalid_uuid",
            "GET",
            "/api/platform-admin/servers/not-a-uuid/license-assignments",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "server_license_assignments_as_the_clusters_owner_is_denied",
            "GET",
            ASSIGNMENTS,
        )
        .bearer_of(Owner)
        .shared_db(),
    ]
}

fn server_action_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- PUT servers/{id}/block --------------------------------------
        case("block_server_ok", "PUT", SERVER_BLOCK)
            .bearer_of(Admin)
            .own_db()
            .probes(&[P_PAUSED_SERVERS, P_AUDIT]),
        case(
            "block_server_that_is_already_blocked",
            "PUT",
            "/api/platform-admin/servers/{db_server_id}/block",
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_PAUSED_SERVERS.0, P_PAUSED_SERVERS.1),
        case(
            "block_server_unknown_id_is_not_found",
            "PUT",
            "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/block",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "block_server_invalid_uuid",
            "PUT",
            "/api/platform-admin/servers/not-a-uuid/block",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "block_server_as_the_clusters_owner_is_denied",
            "PUT",
            SERVER_BLOCK,
        )
        .bearer_of(Owner)
        .shared_db()
        .probe(P_PAUSED_SERVERS.0, P_PAUSED_SERVERS.1),
        // ---- PUT servers/{id}/unblock ------------------------------------
        case(
            "unblock_server_ok",
            "PUT",
            "/api/platform-admin/servers/{db_server_id}/unblock",
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_PAUSED_SERVERS.0, P_PAUSED_SERVERS.1),
        case("unblock_server_that_is_not_blocked", "PUT", SERVER_UNBLOCK)
            .bearer_of(Admin)
            .own_db()
            .probe(P_PAUSED_SERVERS.0, P_PAUSED_SERVERS.1),
        case(
            "unblock_server_unknown_id_is_not_found",
            "PUT",
            "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/unblock",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "unblock_server_as_viewer_is_denied",
            "PUT",
            "/api/platform-admin/servers/{db_server_id}/unblock",
        )
        .bearer_of(Viewer)
        .shared_db()
        .probe(P_PAUSED_SERVERS.0, P_PAUSED_SERVERS.1),
        // ---- PUT servers/{id}/ip-stick-mode ------------------------------
        case("ip_stick_mode_ok", "PUT", IP_STICK)
            .bearer_of(Admin)
            .json(STICK_BODY)
            .own_db()
            .probe(P_STICKY_SERVERS.0, P_STICKY_SERVERS.1),
        case(
            "ip_stick_mode_unknown_server",
            "PUT",
            "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/ip-stick-mode",
        )
        .bearer_of(Admin)
        .json(STICK_BODY)
        .shared_db(),
        case(
            "ip_stick_mode_missing_field_is_rejected_by_the_extractor",
            "PUT",
            IP_STICK,
        )
        .bearer_of(Admin)
        .json("{}")
        .shared_db(),
        case("ip_stick_mode_as_outsider_is_denied", "PUT", IP_STICK)
            .bearer_of(Outsider)
            .json(STICK_BODY)
            .shared_db()
            .probe(P_STICKY_SERVERS.0, P_STICKY_SERVERS.1),
        // ---- POST servers/{id}/issue-license -----------------------------
        case("issue_license_ok", "POST", ISSUE_LICENSE)
            .bearer_of(Admin)
            .json(ISSUE_BODY)
            .own_db()
            .probes(&[P_LICENSES, P_ASSIGNMENTS, P_ACTIVE_ASSIGNMENTS, P_AUDIT]),
        case(
            "issue_license_activates_an_ignored_server",
            "POST",
            "/api/platform-admin/servers/{db_server_id}/issue-license",
        )
        .bearer_of(Admin)
        .json(ISSUE_BODY)
        .own_db()
        .probes(&[
            P_LICENSES,
            (
                "servers with ingest_mode Active",
                "SELECT count(*) FROM servers WHERE ingest_mode = 'Active'",
            ),
        ]),
        // VEZHA-85: an unknown level and an end before the start are refused before any write
        case(
            "issue_license_refuses_an_unknown_level",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Platinum","startDate":"2020-01-01","endDate":"2120-01-01"}"#)
        .own_db()
        .probes(&[P_LICENSES, P_ASSIGNMENTS, P_ACTIVE_ASSIGNMENTS]),
        case(
            "issue_license_refuses_an_end_before_the_start",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Total","startDate":"2021-01-01","endDate":"2020-01-01"}"#)
        .own_db()
        .probes(&[P_LICENSES, P_ASSIGNMENTS, P_ACTIVE_ASSIGNMENTS]),
        // the create route accepts 0 months (end = start); the same day stays a 0-month licence
        case(
            "issue_license_of_one_day_is_a_zero_month_licence",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Total","startDate":"2021-01-01","endDate":"2021-01-01"}"#)
        .own_db()
        .probes(&[P_LICENSES, P_ASSIGNMENTS, P_ACTIVE_ASSIGNMENTS]),
        // duration_months = year difference * 12 + month difference, days ignored
        case(
            "issue_license_partial_year_duration_counts_calendar_months",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Total","startDate":"2026-01-15","endDate":"2026-04-20"}"#)
        .own_db()
        .probes(&[
            (
                "licences stored with duration_months = 3",
                "SELECT count(*) FROM licenses WHERE duration_months = 3",
            ),
            (
                "licences stored for 2026-01-15 .. 2026-04-20",
                "SELECT count(*) FROM licenses WHERE start_date = '2026-01-15' AND end_date = '2026-04-20'",
            ),
            (
                "assignments starting 2026-01-15 on server web",
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{server_id}' AND activates_at = '2026-01-15'",
            ),
        ]),
        case(
            "issue_license_end_day_before_start_day_still_counts_the_month",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Total","startDate":"2026-01-20","endDate":"2026-04-15"}"#)
        .own_db()
        .probe(
            "licences stored with duration_months = 3",
            "SELECT count(*) FROM licenses WHERE duration_months = 3",
        ),
        case(
            "issue_license_across_a_year_boundary",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Total","startDate":"2025-11-30","endDate":"2026-02-01"}"#)
        .own_db()
        .probe(
            "licences stored with duration_months = 3",
            "SELECT count(*) FROM licenses WHERE duration_months = 3",
        ),
        case("issue_license_invalid_start_date", "POST", ISSUE_LICENSE)
            .bearer_of(Admin)
            .json(r#"{"level":"Total","startDate":"01/01/2020","endDate":"2021-01-01"}"#)
            .own_db()
            .probes(&[P_LICENSES, P_ASSIGNMENTS]),
        case("issue_license_invalid_end_date", "POST", ISSUE_LICENSE)
            .bearer_of(Admin)
            .json(r#"{"level":"Total","startDate":"2020-01-01","endDate":"soon"}"#)
            .own_db()
            .probes(&[P_LICENSES, P_ASSIGNMENTS]),
        case(
            "issue_license_unknown_server",
            "POST",
            "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/issue-license",
        )
        .bearer_of(Admin)
        .json(ISSUE_BODY)
        .own_db()
        .probe(P_LICENSES.0, P_LICENSES.1),
        case(
            "issue_license_as_the_clusters_owner_is_denied",
            "POST",
            ISSUE_LICENSE,
        )
        .bearer_of(Owner)
        .json(ISSUE_BODY)
        .own_db()
        .probes(&[P_LICENSES, P_ASSIGNMENTS]),
    ]
}

fn customer_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET customers -----------------------------------------------
        case("list_customers_as_platform_admin", "GET", CUSTOMERS)
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_second_page", "GET", "/api/platform-admin/customers?page=2&pageSize=3")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_page_size_is_clamped_to_200", "GET", "/api/platform-admin/customers?pageSize=1000&page=0")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_page_size_zero_is_clamped_to_one", "GET", "/api/platform-admin/customers?pageSize=0")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_search_by_email", "GET", "/api/platform-admin/customers?search=OWNER&sortField=clusterCount&sortOrder=desc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_search_treats_percent_and_underscore_literally", "GET", "/api/platform-admin/customers?search=%25_")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_sorted_by_email_ascending", "GET", "/api/platform-admin/customers?sortField=email&sortOrder=ASC")
            .bearer_of(Admin)
            .shared_db(),
        // search `Sorting` finds the three customers whose names were set so that
        // every column below orders them differently (see ADMIN_WORLD_SQL)
        case("list_customers_sorted_by_name_ascending", "GET", "/api/platform-admin/customers?search=Sorting&sortField=name&sortOrder=asc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_sorted_by_cluster_count_descending", "GET", "/api/platform-admin/customers?search=Sorting&sortField=clusterCount&sortOrder=desc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_sorted_by_server_count_descending", "GET", "/api/platform-admin/customers?search=Sorting&sortField=serverCount&sortOrder=desc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_sorted_by_license_count_descending", "GET", "/api/platform-admin/customers?search=Sorting&sortField=licenseCount&sortOrder=desc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_sorted_by_license_count_ascending_snake_case_field", "GET", "/api/platform-admin/customers?search=Sorting&sortField=license_count&sortOrder=ASCEND")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_search_matches_the_name_but_not_the_email", "GET", "/api/platform-admin/customers?search=charlie")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_unknown_sort_field_falls_back_to_creation_time", "GET", "/api/platform-admin/customers?sortField=password&sortOrder=sideways")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_including_deleted", "GET", "/api/platform-admin/customers?includeDeleted=true&sortField=email&sortOrder=asc")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_created_window", "GET", "/api/platform-admin/customers?from=2025-01-01T03:00:00Z&to=2025-01-01T05:00:00Z&sortField=email&sortOrder=asc")
            .bearer_of(Admin)
            .shared_db(),
        // VEZHA-193: an unreadable from/to is a 400 (it used to be dropped silently: this case was
        // `list_customers_invalid_dates_are_ignored`, a 200 with every customer); empty is no filter
        case("list_customers_invalid_dates_are_refused", "GET", "/api/platform-admin/customers?from=yesterday&to=tomorrow&pageSize=2")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_an_offset_without_a_colon_is_refused", "GET", "/api/platform-admin/customers?to=2025-01-01T03:00:00%2B0000&pageSize=2")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_a_date_without_a_time_is_refused", "GET", "/api/platform-admin/customers?from=2025-01-01&pageSize=2")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_empty_dates_are_no_filter", "GET", "/api/platform-admin/customers?from=&to=&pageSize=2")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_invalid_page_is_rejected_by_the_extractor", "GET", "/api/platform-admin/customers?page=-1")
            .bearer_of(Admin)
            .shared_db(),
        case("list_customers_as_manager_is_denied", "GET", CUSTOMERS)
            .bearer_of(Manager)
            .shared_db(),
        // ---- GET customers/{id}/licenses ---------------------------------
        case("customer_licenses_as_platform_admin", "GET", CUSTOMER_LICENSES)
            .bearer_of(Admin)
            .shared_db(),
        case("customer_licenses_of_a_customer_without_any", "GET", "/api/platform-admin/customers/{outsider_user_id}/licenses")
            .bearer_of(Admin)
            .shared_db(),
        case("customer_licenses_of_an_unknown_customer_are_empty", "GET", "/api/platform-admin/customers/00000000-0000-4000-8000-00000000dead/licenses")
            .bearer_of(Admin)
            .shared_db(),
        case("customer_licenses_invalid_uuid", "GET", "/api/platform-admin/customers/not-a-uuid/licenses")
            .bearer_of(Admin)
            .shared_db(),
        case("customer_licenses_as_the_customer_itself_is_denied", "GET", CUSTOMER_LICENSES)
            .bearer_of(Owner)
            .shared_db(),
        // ---- POST customers/{id}/block (calls Keycloak) ------------------
        case("block_customer_ok", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[
                P_BLOCKED,
                P_DELETED,
                P_AUDIT,
                (
                    "the outsider (the target) is blocked",
                    "SELECT count(*) FROM app_users WHERE id = '{outsider_user_id}' AND blocked_at IS NOT NULL",
                ),
                (
                    "users other than the target that got blocked (the blocked fixture user excepted)",
                    "SELECT count(*) FROM app_users WHERE blocked_at IS NOT NULL AND id NOT IN ('{outsider_user_id}', '{blocked_user_id}')",
                ),
            ]),
        case("block_customer_keeps_blocked_at_of_a_blocked_customer", "POST", "/api/platform-admin/customers/{blocked_user_id}/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_BLOCKED, P_DELETED, P_BLOCKED_AT_KEPT]),
        case("block_customer_that_owns_clusters", "POST", "/api/platform-admin/customers/{owner_user_id}/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_BLOCKED, P_CLUSTERS, P_SERVERS]),
        case("block_another_platform_admin_is_refused", "POST", "/api/platform-admin/customers/{second_admin_user_id}/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_BLOCKED, P_ADMINS]),
        case("block_customer_cannot_block_yourself", "POST", "/api/platform-admin/customers/{platform_admin_user_id}/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_unknown_id", "POST", "/api/platform-admin/customers/00000000-0000-4000-8000-00000000dead/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_that_is_deleted_is_not_found", "POST", "/api/platform-admin/customers/{deleted_user_id}/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_invalid_uuid", "POST", "/api/platform-admin/customers/not-a-uuid/block")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db(),
        case("block_customer_as_the_customers_cluster_owner_is_denied", "POST", CUSTOMER_BLOCK)
            .bearer_of(Owner)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_keycloak_token_endpoint_fails_and_the_row_stays_unblocked", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(500))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_keycloak_refuses_the_admin_credentials", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(401))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_keycloak_user_call_fails_and_the_row_stays_unblocked", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(500))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_keycloak_does_not_know_the_user", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(404))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("block_customer_keycloak_is_unreachable", "POST", CUSTOMER_BLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::Unreachable)
            .own_db()
            .probes(CUSTOMER_PROBES),
        // ---- POST customers/{id}/unblock (calls Keycloak) ----------------
        case("unblock_customer_ok", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_another_platform_admin_is_allowed", "POST", "/api/platform-admin/customers/{second_admin_user_id}/unblock")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_BLOCKED, P_ADMINS]),
        case("unblock_customer_that_is_not_blocked", "POST", "/api/platform-admin/customers/{outsider_user_id}/unblock")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_that_is_deleted_is_not_found", "POST", "/api/platform-admin/customers/{deleted_user_id}/unblock")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_unknown_id", "POST", "/api/platform-admin/customers/00000000-0000-4000-8000-00000000dead/unblock")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db(),
        case("unblock_customer_keycloak_user_call_fails_and_the_row_stays_blocked", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(500))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_keycloak_token_endpoint_fails", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(500))
            .own_db()
            .probes(CUSTOMER_PROBES),
        // (VEZHA-97 QA) the Keycloak failure modes that block and delete had a case for and
        // unblock had not; recorded on the tree BEFORE the connection change and unchanged since
        case("unblock_customer_keycloak_refuses_the_admin_credentials", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(401))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_keycloak_does_not_know_the_user", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(404))
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_keycloak_is_unreachable", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Admin)
            .kc(AdminMode::Unreachable)
            .own_db()
            .probes(CUSTOMER_PROBES),
        case("unblock_customer_as_outsider_is_denied", "POST", CUSTOMER_UNBLOCK)
            .bearer_of(Outsider)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(CUSTOMER_PROBES),
        // ---- DELETE customers/{id} (calls Keycloak) ----------------------
        case("delete_customer_ok", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_USERS, P_OTPS, P_AUDIT]),
        case("delete_customer_that_owns_clusters_leaves_them_behind", "DELETE", "/api/platform-admin/customers/{owner_user_id}")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[
                P_DELETED,
                P_USERS,
                P_CLUSTERS,
                P_SERVERS,
                P_LIVE_LICENSES,
                P_ACTIVE_ASSIGNMENTS,
                P_OTPS,
                (
                    "cluster members (all clusters)",
                    "SELECT count(*) FROM cluster_members",
                ),
            ]),
        case("delete_customer_cannot_delete_yourself", "DELETE", "/api/platform-admin/customers/{platform_admin_user_id}")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_that_is_already_deleted", "DELETE", "/api/platform-admin/customers/{deleted_user_id}")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_unknown_id", "DELETE", "/api/platform-admin/customers/00000000-0000-4000-8000-00000000dead")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_another_platform_admin_is_refused", "DELETE", "/api/platform-admin/customers/{second_admin_user_id}")
            .bearer_of(Admin)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_ADMINS]),
        case("delete_customer_as_outsider_is_denied", "DELETE", CUSTOMER)
            .bearer_of(Outsider)
            .kc(AdminMode::Ok)
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_keycloak_token_endpoint_fails_and_the_row_stays_live", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(500))
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_keycloak_refuses_the_admin_credentials", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::TokenStatus(401))
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_keycloak_user_call_fails_and_the_row_stays_live", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(500))
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_keycloak_does_not_know_the_user", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::UsersStatus(404))
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
        case("delete_customer_keycloak_is_unreachable", "DELETE", CUSTOMER)
            .bearer_of(Admin)
            .kc(AdminMode::Unreachable)
            .own_db()
            .probes(&[P_DELETED, P_USERS]),
    ]
}

fn license_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- POST licenses -----------------------------------------------
        case("create_license_ok", "POST", LICENSES)
            .bearer_of(Admin)
            .json(CREATE_LICENSE_BODY)
            .own_db()
            .probes(&[P_LICENSES, P_AUDIT]),
        case("create_license_starting_in_the_future_is_not_active_yet", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12,"startDate":"2099-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_zero_months_ends_the_day_it_starts", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{owner_user_id}","level":"Free","durationMonths":0,"startDate":"2020-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_for_a_blocked_customer_is_accepted", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{blocked_user_id}","level":"Level720","durationMonths":6,"startDate":"2020-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_for_an_unknown_customer_is_a_bad_request", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"00000000-0000-4000-8000-00000000dead","level":"Total","durationMonths":12,"startDate":"2020-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_invalid_level", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{owner_user_id}","level":"Platinum","durationMonths":12,"startDate":"2020-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_invalid_start_date", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12,"startDate":"2020-13-45"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_invalid_customer_uuid", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"nobody","level":"Total","durationMonths":12,"startDate":"2020-01-01"}"#)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        case("create_license_missing_duration_is_rejected_by_the_extractor", "POST", LICENSES)
            .bearer_of(Admin)
            .json(r#"{"customerId":"{owner_user_id}","level":"Total"}"#)
            .own_db(),
        case("create_license_as_cluster_owner_is_denied", "POST", LICENSES)
            .bearer_of(Owner)
            .json(CREATE_LICENSE_BODY)
            .own_db()
            .probe(P_LICENSES.0, P_LICENSES.1),
        // ---- PUT licenses/{id}/pause -------------------------------------
        case("pause_license_ok", "PUT", LICENSE_PAUSE)
            .bearer_of(Admin)
            .json(PAUSE_LICENSE_BODY)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        case("pause_license_that_is_already_paused", "PUT", "/api/platform-admin/licenses/{paused_license_id}/pause")
            .bearer_of(Admin)
            .json(PAUSE_LICENSE_BODY)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        case("pause_license_that_is_deleted_is_not_found", "PUT", "/api/platform-admin/licenses/{deleted_license_id}/pause")
            .bearer_of(Admin)
            .json(PAUSE_LICENSE_BODY)
            .own_db(),
        case("pause_license_that_is_cancelled_is_a_conflict", "PUT", "/api/platform-admin/licenses/{cancelled_license_id}/pause")
            .bearer_of(Admin)
            .json(PAUSE_LICENSE_BODY)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        case("pause_license_unknown_id", "PUT", "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/pause")
            .bearer_of(Admin)
            .json(PAUSE_LICENSE_BODY)
            .own_db(),
        case("pause_license_without_a_reason_is_rejected_by_the_extractor", "PUT", LICENSE_PAUSE)
            .bearer_of(Admin)
            .json("{}")
            .own_db(),
        case("pause_license_as_cluster_owner_is_denied", "PUT", LICENSE_PAUSE)
            .bearer_of(Owner)
            .json(PAUSE_LICENSE_BODY)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        // ---- PUT licenses/{id}/unpause -----------------------------------
        case("unpause_license_ok", "PUT", LICENSE_UNPAUSE)
            .bearer_of(Admin)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        case("unpause_license_that_is_not_paused", "PUT", "/api/platform-admin/licenses/{license_id}/unpause")
            .bearer_of(Admin)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        case("unpause_license_unknown_id", "PUT", "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/unpause")
            .bearer_of(Admin)
            .own_db(),
        case("unpause_license_as_viewer_is_denied", "PUT", LICENSE_UNPAUSE)
            .bearer_of(Viewer)
            .own_db()
            .probe(P_PAUSED_LICENSES.0, P_PAUSED_LICENSES.1),
        // ---- PUT licenses/{id}/cancel ------------------------------------
        case("cancel_license_ok", "PUT", LICENSE_CANCEL)
            .bearer_of(Admin)
            .json(CANCEL_BODY)
            .own_db()
            .probes(&[
                P_CANCELLED_LICENSES,
                P_ACTIVE_ASSIGNMENTS,
                P_ASSIGNMENTS,
                (
                    "licence-total: cancelled_at set",
                    "SELECT count(*) FROM licenses WHERE id = '{license_id}' AND cancelled_at IS NOT NULL",
                ),
                (
                    "licence-total: reason and comment as sent",
                    "SELECT count(*) FROM licenses WHERE id = '{license_id}' AND cancel_reason = 'requested by the customer' AND cancel_comment = 'moved to another provider'",
                ),
                (
                    "licence-total: is_active column",
                    "SELECT count(*) FROM licenses WHERE id = '{license_id}' AND is_active",
                ),
                (
                    "assignments of licence-total deactivated today",
                    "SELECT count(*) FROM server_license_assignments WHERE license_id = '{license_id}' AND deactivated_at = CURRENT_DATE",
                ),
                (
                    "assignments of OTHER licences deactivated today",
                    "SELECT count(*) FROM server_license_assignments WHERE license_id <> '{license_id}' AND deactivated_at = CURRENT_DATE",
                ),
                (
                    "licences other than licence-total cancelled by this call",
                    "SELECT count(*) FROM licenses WHERE id <> '{license_id}' AND cancel_reason = 'requested by the customer'",
                ),
            ]),
        case("cancel_license_default_reason", "PUT", LICENSE_CANCEL)
            .bearer_of(Admin)
            .json("{}")
            .own_db()
            .probes(&[
                P_CANCELLED_LICENSES,
                (
                    "licence-total: reason defaulted, no comment",
                    "SELECT count(*) FROM licenses WHERE id = '{license_id}' AND cancel_reason = 'Cancelled by admin' AND cancel_comment IS NULL",
                ),
            ]),
        case("cancel_license_that_is_already_cancelled", "PUT", "/api/platform-admin/licenses/{cancelled_license_id}/cancel")
            .bearer_of(Admin)
            .json(CANCEL_BODY)
            .own_db()
            .probes(&[
                P_CANCELLED_LICENSES,
                (
                    "the cancelled licence keeps its first reason and comment",
                    "SELECT count(*) FROM licenses WHERE id = '{cancelled_license_id}' AND cancel_reason = 'Cancelled by admin' AND cancel_comment = 'duplicate order'",
                ),
                (
                    "assignments of the cancelled licence still active",
                    "SELECT count(*) FROM server_license_assignments WHERE license_id = '{cancelled_license_id}' AND deactivated_at IS NULL",
                ),
            ]),
        case("cancel_license_that_is_deleted_is_not_found", "PUT", "/api/platform-admin/licenses/{deleted_license_id}/cancel")
            .bearer_of(Admin)
            .json(CANCEL_BODY)
            .own_db(),
        case("cancel_license_unknown_id", "PUT", "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/cancel")
            .bearer_of(Admin)
            .json(CANCEL_BODY)
            .own_db(),
        case("cancel_license_without_a_body_is_rejected_by_the_extractor", "PUT", LICENSE_CANCEL)
            .bearer_of(Admin)
            .own_db(),
        case("cancel_license_as_outsider_is_denied", "PUT", LICENSE_CANCEL)
            .bearer_of(Outsider)
            .json(CANCEL_BODY)
            .own_db()
            .probes(&[P_CANCELLED_LICENSES, P_ACTIVE_ASSIGNMENTS]),
        // ---- DELETE licenses/{id} ----------------------------------------
        case("delete_license_ok_deactivates_its_server_assignment", "DELETE", LICENSE)
            .bearer_of(Admin)
            .own_db()
            .probes(&[P_LIVE_LICENSES, P_LICENSES, P_ACTIVE_ASSIGNMENTS, P_ASSIGNMENTS]),
        case("delete_license_that_is_already_deleted", "DELETE", "/api/platform-admin/licenses/{deleted_license_id}")
            .bearer_of(Admin)
            .own_db()
            .probe(P_LIVE_LICENSES.0, P_LIVE_LICENSES.1),
        case("delete_license_unknown_id", "DELETE", "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead")
            .bearer_of(Admin)
            .own_db(),
        case("delete_license_invalid_uuid", "DELETE", "/api/platform-admin/licenses/not-a-uuid")
            .bearer_of(Admin)
            .own_db(),
        case("delete_license_as_cluster_owner_is_denied", "DELETE", LICENSE)
            .bearer_of(Owner)
            .own_db()
            .probes(&[P_LIVE_LICENSES, P_ACTIVE_ASSIGNMENTS]),
    ]
}

fn geo_cases() -> Vec<Case> {
    use Who::*;
    vec![
        // ---- GET geo-blocks/user/{id} ------------------------------------
        case("geo_blocks_of_a_user", "GET", GEO_BY_USER)
            .bearer_of(Admin)
            .shared_db(),
        case(
            "geo_blocks_of_a_user_without_any",
            "GET",
            "/api/platform-admin/geo-blocks/user/{outsider_user_id}",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "geo_blocks_of_an_unknown_user_are_empty",
            "GET",
            "/api/platform-admin/geo-blocks/user/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "geo_blocks_invalid_uuid",
            "GET",
            "/api/platform-admin/geo-blocks/user/not-a-uuid",
        )
        .bearer_of(Admin)
        .shared_db(),
        case(
            "geo_blocks_of_oneself_as_the_owner_is_denied",
            "GET",
            GEO_BY_USER,
        )
        .bearer_of(Owner)
        .shared_db(),
        // ---- POST geo-blocks/by-user -------------------------------------
        case("create_geo_block_ok", "POST", GEO_CREATE)
            .bearer_of(Admin)
            .json(GEO_BODY)
            .own_db()
            .probe(P_GEO.0, P_GEO.1),
        case(
            "create_geo_block_duplicate_is_a_conflict",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(Admin)
        .json(r#"{"userId":"{owner_user_id}","level":"Country","code":"DE"}"#)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case(
            "create_geo_block_empty_code_is_a_bad_request",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(Admin)
        .json(r#"{"userId":"{user_id}","level":"City","code":""}"#)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case("create_geo_block_invalid_code", "POST", GEO_CREATE)
            .bearer_of(Admin)
            .json(r#"{"userId":"{user_id}","level":"Country","code":"Germany"}"#)
            .own_db()
            .probe(P_GEO.0, P_GEO.1),
        case(
            "create_geo_block_for_a_deleted_user_is_accepted",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(Admin)
        .json(r#"{"userId":"{deleted_user_id}","level":"Country","code":"FR"}"#)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case("create_geo_block_invalid_level", "POST", GEO_CREATE)
            .bearer_of(Admin)
            .json(r#"{"userId":"{user_id}","level":"country","code":"FR"}"#)
            .own_db()
            .probe(P_GEO.0, P_GEO.1),
        case(
            "create_geo_block_unknown_user_is_a_bad_request",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(Admin)
        .json(r#"{"userId":"00000000-0000-4000-8000-00000000dead","level":"Country","code":"FR"}"#)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case("create_geo_block_invalid_user_uuid", "POST", GEO_CREATE)
            .bearer_of(Admin)
            .json(r#"{"userId":"x","level":"Country","code":"FR"}"#)
            .own_db(),
        case(
            "create_geo_block_as_the_user_itself_is_denied",
            "POST",
            GEO_CREATE,
        )
        .bearer_of(Viewer)
        .json(GEO_BODY)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        // ---- DELETE geo-blocks/{id} --------------------------------------
        case("delete_geo_block_ok", "DELETE", GEO_DELETE)
            .bearer_of(Admin)
            .own_db()
            .probe(P_GEO.0, P_GEO.1),
        case(
            "delete_geo_block_of_another_customer_is_accepted_by_id_alone",
            "DELETE",
            "/api/platform-admin/geo-blocks/{other_geo_block_id}",
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case(
            "delete_geo_block_unknown_id",
            "DELETE",
            "/api/platform-admin/geo-blocks/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        case(
            "delete_geo_block_invalid_uuid",
            "DELETE",
            "/api/platform-admin/geo-blocks/not-a-uuid",
        )
        .bearer_of(Admin)
        .own_db(),
        case(
            "delete_geo_block_as_the_blocked_customer_is_denied",
            "DELETE",
            GEO_DELETE,
        )
        .bearer_of(Owner)
        .own_db()
        .probe(P_GEO.0, P_GEO.1),
        // ---- GET global-geo-blocks ---------------------------------------
        case("list_global_geo_blocks", "GET", GLOBAL_GEO)
            .bearer_of(Admin)
            .shared_db(),
        case(
            "list_global_geo_blocks_as_outsider_is_denied",
            "GET",
            GLOBAL_GEO,
        )
        .bearer_of(Outsider)
        .shared_db(),
        // ---- POST global-geo-blocks --------------------------------------
        case("create_global_geo_block_ok", "POST", GLOBAL_GEO)
            .bearer_of(Admin)
            .json(GLOBAL_GEO_BODY)
            .own_db()
            .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_total_type_and_a_city",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"City","code":"Berlin","blockType":"Total"}"#)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_empty_code_is_a_bad_request",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"City","code":"","blockType":"Total"}"#)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case("create_global_geo_block_invalid_code", "POST", GLOBAL_GEO)
            .bearer_of(Admin)
            .json(r#"{"level":"Country","code":"zz!","blockType":"Ingress"}"#)
            .own_db()
            .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_duplicate_is_a_conflict",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Country","code":"RU","blockType":"Ingress"}"#)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_same_code_other_type_is_accepted",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Country","code":"RU","blockType":"Total"}"#)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case("create_global_geo_block_invalid_level", "POST", GLOBAL_GEO)
            .bearer_of(Admin)
            .json(r#"{"level":"Planet","code":"X","blockType":"Total"}"#)
            .own_db()
            .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_invalid_block_type",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Admin)
        .json(r#"{"level":"Country","code":"X","blockType":"Egress"}"#)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "create_global_geo_block_as_cluster_owner_is_denied",
            "POST",
            GLOBAL_GEO,
        )
        .bearer_of(Owner)
        .json(GLOBAL_GEO_BODY)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        // ---- DELETE global-geo-blocks/{id} -------------------------------
        case("delete_global_geo_block_ok", "DELETE", GLOBAL_GEO_DELETE)
            .bearer_of(Admin)
            .own_db()
            .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "delete_global_geo_block_unknown_id",
            "DELETE",
            "/api/platform-admin/global-geo-blocks/00000000-0000-4000-8000-00000000dead",
        )
        .bearer_of(Admin)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
        case(
            "delete_global_geo_block_as_cluster_admin_is_denied",
            "DELETE",
            GLOBAL_GEO_DELETE,
        )
        .bearer_of(ClusterAdmin)
        .own_db()
        .probe(P_GLOBAL_GEO.0, P_GLOBAL_GEO.1),
    ]
}

/// Routes that talk to the metrics database (the plain-Postgres stand-in of
/// `Env::Metrics`, or no metrics database at all).
fn metrics_cases() -> Vec<Case> {
    use Who::*;
    let samples_of_web = (
        "metric samples of server web (metrics database)",
        "@metrics SELECT count(*) FROM metric_samples WHERE server_id = '{server_id}'",
    );
    let samples_all = (
        "metric samples (metrics database)",
        "@metrics SELECT count(*) FROM metric_samples",
    );
    let buckets = (
        "1-minute buckets (metrics database)",
        "@metrics SELECT count(*) FROM metric_samples_1m",
    );
    vec![
        // ---- GET servers/disk-usage --------------------------------------
        case("disk_usage_with_samples", "GET", DISK_USAGE)
            .bearer_of(Admin)
            .env(Env::Metrics)
            .shared_db(),
        case(
            "disk_usage_without_a_metrics_database_is_empty",
            "GET",
            DISK_USAGE,
        )
        .bearer_of(Admin)
        .shared_db(),
        case("disk_usage_as_cluster_owner_is_denied", "GET", DISK_USAGE)
            .bearer_of(Owner)
            .env(Env::Metrics)
            .shared_db(),
        // ---- POST servers/{id}/clear-metrics -----------------------------
        case("clear_metrics_ok", "POST", CLEAR_METRICS)
            .bearer_of(Admin)
            .env(Env::Metrics)
            .own_db()
            .probes(&[samples_of_web, buckets]),
        case(
            "clear_metrics_of_a_server_without_samples",
            "POST",
            "/api/platform-admin/servers/{other_server_id}/clear-metrics",
        )
        .bearer_of(Admin)
        .env(Env::Metrics)
        .own_db()
        .probes(&[samples_of_web]),
        case(
            "clear_metrics_invalid_uuid",
            "POST",
            "/api/platform-admin/servers/not-a-uuid/clear-metrics",
        )
        .bearer_of(Admin)
        .env(Env::Metrics)
        .own_db()
        .probes(&[samples_all]),
        case(
            "clear_metrics_without_a_metrics_database_in_database_mode",
            "POST",
            CLEAR_METRICS,
        )
        .bearer_of(Admin)
        .own_db(),
        case(
            "clear_metrics_as_the_clusters_owner_is_denied",
            "POST",
            CLEAR_METRICS,
        )
        .bearer_of(Owner)
        .env(Env::Metrics)
        .own_db()
        .probes(&[samples_all]),
        // ---- POST vacuum-metrics -----------------------------------------
        case("vacuum_metrics_is_accepted", "POST", VACUUM)
            .bearer_of(Admin)
            .env(Env::Metrics)
            .own_db(),
        case(
            "vacuum_metrics_without_a_metrics_database_in_database_mode",
            "POST",
            VACUUM,
        )
        .bearer_of(Admin)
        .own_db(),
        case("vacuum_metrics_as_viewer_is_denied", "POST", VACUUM)
            .bearer_of(Viewer)
            .env(Env::Metrics)
            .own_db(),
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
    shared_read_matrix(ADMIN_ACTORS, name, path)
}

fn read_matrices() -> Vec<Matrix> {
    vec![
        read_matrix("get_users", USERS),
        read_matrix("get_clusters", CLUSTERS),
        read_matrix("get_servers", SERVERS),
        read_matrix("get_disk_usage", DISK_USAGE).env(Env::Metrics),
        read_matrix("get_server_license_assignments", ASSIGNMENTS),
        read_matrix("get_customers", CUSTOMERS),
        read_matrix("get_customer_licenses", CUSTOMER_LICENSES),
        read_matrix("get_user_geo_blocks", GEO_BY_USER),
        read_matrix("get_global_geo_blocks", GLOBAL_GEO),
    ]
}

/// Own database per cell: the routes write, and the row shows which cells did.
fn write_matrix(
    name: &'static str,
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    probes: &[(&'static str, &'static str)],
) -> Matrix {
    own_write_matrix(ADMIN_ACTORS, name, method, path, body, probes)
}

fn write_matrices() -> Vec<Matrix> {
    vec![
        write_matrix(
            "put_user_license",
            "PUT",
            USER_LICENSE,
            Some(LICENSE_BODY),
            &[(
                "users on Level360",
                "SELECT count(*) FROM app_users WHERE license_level = 'Level360'",
            )],
        ),
        write_matrix(
            "put_user_pause",
            "PUT",
            USER_PAUSE,
            Some(PAUSE_BODY),
            &[P_PAUSED_USERS],
        ),
        write_matrix(
            "put_user_ip_policy",
            "PUT",
            USER_IP_POLICY,
            Some(IP_POLICY_BODY),
            &[(
                "users with policy Deny",
                "SELECT count(*) FROM app_users WHERE ip_mismatch_policy = 'Deny'",
            )],
        ),
        write_matrix(
            "put_user_role",
            "PUT",
            USER_ROLE,
            Some(ROLE_BODY),
            &[P_ADMINS],
        ),
        write_matrix(
            "put_server_block",
            "PUT",
            SERVER_BLOCK,
            None,
            &[P_PAUSED_SERVERS],
        ),
        write_matrix(
            "put_server_unblock",
            "PUT",
            "/api/platform-admin/servers/{db_server_id}/unblock",
            None,
            &[P_PAUSED_SERVERS],
        ),
        write_matrix(
            "put_server_ip_stick_mode",
            "PUT",
            IP_STICK,
            Some(STICK_BODY),
            &[P_STICKY_SERVERS],
        ),
        write_matrix(
            "post_server_issue_license",
            "POST",
            ISSUE_LICENSE,
            Some(ISSUE_BODY),
            &[P_LICENSES, P_ASSIGNMENTS],
        ),
        write_matrix(
            "post_server_clear_metrics",
            "POST",
            CLEAR_METRICS,
            None,
            &[(
                "metric samples (metrics database)",
                "@metrics SELECT count(*) FROM metric_samples",
            )],
        )
        .env(Env::Metrics),
        write_matrix(
            "post_customer_block",
            "POST",
            CUSTOMER_BLOCK,
            None,
            CUSTOMER_PROBES,
        )
        .with_kc_calls(),
        write_matrix(
            "post_customer_unblock",
            "POST",
            CUSTOMER_UNBLOCK,
            None,
            CUSTOMER_PROBES,
        )
        .with_kc_calls(),
        write_matrix("delete_customer", "DELETE", CUSTOMER, None, CUSTOMER_PROBES).with_kc_calls(),
        write_matrix(
            "post_license",
            "POST",
            LICENSES,
            Some(CREATE_LICENSE_BODY),
            &[P_LICENSES],
        ),
        write_matrix(
            "put_license_pause",
            "PUT",
            LICENSE_PAUSE,
            Some(PAUSE_LICENSE_BODY),
            &[P_PAUSED_LICENSES],
        ),
        write_matrix(
            "put_license_unpause",
            "PUT",
            LICENSE_UNPAUSE,
            None,
            &[P_PAUSED_LICENSES],
        ),
        write_matrix(
            "put_license_cancel",
            "PUT",
            LICENSE_CANCEL,
            Some(CANCEL_BODY),
            &[P_CANCELLED_LICENSES, P_ACTIVE_ASSIGNMENTS],
        ),
        write_matrix(
            "delete_license",
            "DELETE",
            LICENSE,
            None,
            &[P_LIVE_LICENSES],
        ),
        write_matrix(
            "post_geo_block",
            "POST",
            GEO_CREATE,
            Some(GEO_BODY),
            &[P_GEO],
        ),
        write_matrix("delete_geo_block", "DELETE", GEO_DELETE, None, &[P_GEO]),
        write_matrix(
            "post_global_geo_block",
            "POST",
            GLOBAL_GEO,
            Some(GLOBAL_GEO_BODY),
            &[P_GLOBAL_GEO],
        ),
        write_matrix(
            "delete_global_geo_block",
            "DELETE",
            GLOBAL_GEO_DELETE,
            None,
            &[P_GLOBAL_GEO],
        ),
        write_matrix("post_vacuum_metrics", "POST", VACUUM, None, &[]).env(Env::Metrics),
    ]
}

// ---------------------------------------------------------------------------
// Behaviour that a snapshot cannot express (database tier, each on its own
// fixture database)
// ---------------------------------------------------------------------------

// `call`, `scalar` and `code_of` are shared helpers of the runner (VEZHA-47).

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_who_is_blocked_or_deleted_is_refused_before_the_role_check() {
    assert_clean_environment();
    for (column, expected_code) in [("blocked_at", "0x00010017"), ("deleted_at", "0x00010016")] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let before = call(&built, Some(Who::Admin), "GET", USERS, None).await;
        assert_eq!(before.status, StatusCode::OK, "{}", before.text());

        let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "admin-suite-probe")
            .await
            .unwrap();
        client
            .execute(
                &format!(
                    "UPDATE app_users SET {column} = NOW() WHERE id = '{}'",
                    built.fixture.as_ref().unwrap().id("platform_admin_user_id")
                ),
                &[],
            )
            .await
            .unwrap();
        let after = call(&built, Some(Who::Admin), "GET", USERS, None).await;
        assert_eq!(
            (after.status, code_of(&after).as_deref()),
            (StatusCode::FORBIDDEN, Some(expected_code)),
            "{column}: {}",
            after.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_issued_before_a_role_change_still_decides_until_it_is_refreshed() {
    // VEZHA-84 (berserk, an orchestrator default pending the owner's veto; TESTING.md "The
    // platform-admin role is driven in Keycloak"). This was
    // `a_role_change_is_overwritten_by_the_next_request_of_that_user`: the VEZHA-46 pin that the
    // role route "succeeds" and the next request undoes it is flipped. The route now drives
    // Keycloak (see `a_role_change_is_made_in_keycloak_and_a_failure_there_stores_nothing`); what
    // stays pinned here is the residue: a token issued BEFORE the change carries the old claim.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let promoted = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{outsider_user_id}/role",
        Some(ROLE_BODY),
    )
    .await;
    assert_eq!(promoted.status, StatusCode::OK, "{}", promoted.text());
    assert_eq!(promoted.json()["isPlatformAdmin"], true);
    assert_eq!(
        scalar(
            &built,
            "SELECT is_admin::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true"
    );

    // The outsider's token carries no `platform-admin` role: the claim, not the
    // stored flag, decides, and the request rewrites the flag.
    let denied = call(&built, Some(Who::Outsider), "GET", USERS, None).await;
    assert_eq!(
        (denied.status, code_of(&denied).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00080038")),
        "{}",
        denied.text()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT is_admin::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "false",
        "the old token (no admin claim) rewrote the flag at the user's next request"
    );
}

/// The calls the stub Keycloak recorded, as `METHOD path` (the outsider's id shown as
/// `<outsider>`).
fn kc_calls(built: &Built) -> Vec<String> {
    let outsider = built
        .fixture
        .as_ref()
        .expect("a database app")
        .resolve("{outsider_user_id}");
    built
        .app
        .stub
        .admin_calls()
        .iter()
        .map(|c| format!("{} {}", c.method, c.path.replace(&outsider, "<outsider>")))
        .collect()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_role_change_is_made_in_keycloak_and_a_failure_there_stores_nothing() {
    // VEZHA-84: the role is owned by the identity provider; the route grants or removes the
    // realm role FIRST and stores the flag only after that succeeded.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let token_call = "POST /realms/master/protocol/openid-connect/token".to_string();
    let lookup = "GET /admin/realms/vezha-test/roles/platform-admin".to_string();
    let mapping = "/admin/realms/vezha-test/users/<outsider>/role-mappings/realm";
    let flag = || {
        scalar(
            &built,
            "SELECT is_admin::text FROM app_users WHERE id = '{outsider_user_id}'",
        )
    };
    let put = |body: &'static str| {
        call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{outsider_user_id}/role",
            Some(body),
        )
    };

    // Keycloak refuses the role mapping: the identity-provider failure, nothing stored
    built
        .app
        .stub
        .set_admin_mode(AdminMode::RoleMappingStatus(500));
    built.app.stub.clear_admin_calls();
    let failed = put(ROLE_BODY).await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00010035")),
        "{}",
        failed.text()
    );
    assert_eq!(flag().await, "false", "no database-first state");
    assert_eq!(
        kc_calls(&built),
        vec![
            token_call.clone(),
            lookup.clone(),
            format!("POST {mapping}")
        ]
    );

    // Keycloak takes it: the flag is stored, after the calls in this order
    built.app.stub.set_admin_mode(AdminMode::Ok);
    built.app.stub.clear_admin_calls();
    let promoted = put(ROLE_BODY).await;
    assert_eq!(promoted.status, StatusCode::OK, "{}", promoted.text());
    assert_eq!(promoted.json()["isPlatformAdmin"], true);
    assert_eq!(flag().await, "true");
    assert_eq!(
        kc_calls(&built),
        vec![
            token_call.clone(),
            lookup.clone(),
            format!("POST {mapping}")
        ]
    );
    let sent = built.app.stub.admin_calls();
    assert_eq!(
        sent[2].body,
        r#"[{"id":"stub-role-id-platform-admin","name":"platform-admin"}]"#
    );
    assert_eq!(
        sent[2].authorization.as_deref(),
        Some("Bearer stub-keycloak-admin-token")
    );

    // A token issued AFTER the change carries the claim: the promotion lasts at the next request
    let fixture = built.fixture.as_ref().expect("a database app");
    let fresh = built
        .app
        .stub
        .mint(&token_spec(Who::Outsider, Some(fixture)).admin());
    let lasting = built
        .app
        .fetch(
            TestRequest::new("GET", USERS)
                .bearer(&fresh)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(lasting.status, StatusCode::OK, "{}", lasting.text());
    assert_eq!(flag().await, "true", "the promotion lasted");

    // The promoted user is now a platform admin like any other: the VEZHA-88 refusal stands in
    // front of Keycloak (no call), and the role stays
    built.app.stub.clear_admin_calls();
    let refused = put(r#"{"isPlatformAdmin":false}"#).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00080042")),
        "{}",
        refused.text()
    );
    assert_eq!(flag().await, "true");
    assert!(kc_calls(&built).is_empty(), "{:?}", kc_calls(&built));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn removing_the_role_calls_delete_on_the_mapping_before_the_flag_is_cleared() {
    // VEZHA-84: the removal direction on a user that is not a platform admin: the route's
    // removal drives `DELETE` of the role mapping, and a failure there answers 500.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let demote = || {
        call(
            &built,
            Some(Who::Admin),
            "PUT",
            "/api/platform-admin/users/{outsider_user_id}/role",
            Some(r#"{"isPlatformAdmin":false}"#),
        )
    };
    built
        .app
        .stub
        .set_admin_mode(AdminMode::RoleMappingStatus(500));
    built.app.stub.clear_admin_calls();
    let failed = demote().await;
    assert_eq!(
        (failed.status, code_of(&failed).as_deref()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("0x00010035")),
        "{}",
        failed.text()
    );
    built.app.stub.set_admin_mode(AdminMode::Ok);
    built.app.stub.clear_admin_calls();
    let done = demote().await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["isPlatformAdmin"], false);
    assert_eq!(
        kc_calls(&built).last().map(String::as_str),
        Some("DELETE /admin/realms/vezha-test/users/<outsider>/role-mappings/realm")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_paused_user_is_refused_except_for_the_identity_read_and_an_unpaused_one_is_let_in_again()
{
    // VEZHA-91 (berserk, an orchestrator default pending the owner's veto; TESTING.md "A paused
    // user is refused"). This was `a_paused_user_can_still_use_the_api`: the VEZHA-46 pin that a
    // paused user still got 200 is flipped on purpose.
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    let paused = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{owner_user_id}/pause",
        Some(PAUSE_BODY),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    assert_eq!(paused.json()["platformPaused"], true);
    // a read, a write-shaped route and an admin route (refused as a paused account before the
    // role is looked at): the same fixed 403 and text
    for (method, path, body) in [
        ("GET", "/api/clusters", None),
        ("GET", "/api/platform-admin/users", None),
        (
            "PUT",
            "/api/platform-admin/users/{owner_user_id}/pause",
            Some(PAUSE_BODY),
        ),
    ] {
        let refused = call(&built, Some(Who::Owner), method, path, body).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00010029")),
            "{method} {path}: {}",
            refused.text()
        );
        assert!(
            refused.text().contains("account has been paused"),
            "{method} {path}: {}",
            refused.text()
        );
    }
    // the identity read is the one exception: the frontend shows the paused state from it
    let me = call(&built, Some(Who::Owner), "GET", "/api/auth/me", None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    // unpausing takes effect on the very next request
    let unpaused = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{owner_user_id}/pause",
        Some(r#"{"paused":false}"#),
    )
    .await;
    assert_eq!(unpaused.status, StatusCode::OK, "{}", unpaused.text());
    let clusters = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
    assert_eq!(clusters.status, StatusCode::OK, "{}", clusters.text());
    assert_eq!(
        clusters.json().as_array().map(Vec::len),
        Some(2),
        "the unpaused owner sees both of its clusters again"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_with_the_pause_flag_is_not_refused() {
    // VEZHA-91: the flag never refuses a platform admin (the stored is_admin of the row decides)
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let paused = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{platform_admin_user_id}/pause",
        Some(PAUSE_BODY),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    assert_eq!(paused.json()["platformPaused"], true);
    for path in [USERS, "/api/clusters", "/api/auth/me"] {
        let answer = call(&built, Some(Who::Admin), "GET", path, None).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "a paused platform admin on {path}: {}",
            answer.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocked_paused_user_still_reads_as_blocked() {
    // VEZHA-91: the precedence is the shared one (deleted, blocked, then paused)
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let paused = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{outsider_user_id}/pause",
        Some(PAUSE_BODY),
    )
    .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    let blocked = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(blocked.status, StatusCode::NO_CONTENT, "{}", blocked.text());
    let refused = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010017"))
    );
    let me = call(&built, Some(Who::Outsider), "GET", "/api/auth/me", None).await;
    assert_eq!(
        (me.status, code_of(&me).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010017"))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_blocked_customer_is_refused_on_the_next_request_and_an_unblocked_one_is_let_in_again() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
    assert_eq!(before.status, StatusCode::OK);
    let blocked = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(blocked.status, StatusCode::NO_CONTENT, "{}", blocked.text());
    let refused = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010017"))
    );
    let unblocked = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/customers/{outsider_user_id}/unblock",
        None,
    )
    .await;
    assert_eq!(
        unblocked.status,
        StatusCode::NO_CONTENT,
        "{}",
        unblocked.text()
    );
    let again = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
    assert_eq!(again.status, StatusCode::OK);
    // block, unblock: two admin tokens, two user updates, in this order
    let calls: Vec<String> = built
        .app
        .stub
        .admin_calls()
        .iter()
        .map(|c| format!("{} {}", c.method, c.path.rsplit('/').next().unwrap_or("")))
        .collect();
    assert_eq!(calls.len(), 4, "{calls:?}");
    assert!(
        calls[0].starts_with("POST token") && calls[2].starts_with("POST token"),
        "{calls:?}"
    );
}

// ---- VEZHA-89: blocking a blocked customer keeps the first blocked_at -------

/// The instant the fixture gives its blocked user, and the one the tests below put on other
/// customers to make "the first time" an old, fixed value (no sleeps, no clock to control).
const FIRST_BLOCK: &str = "2025-01-01 00:00:00+00";

const BLOCKED_USER_BLOCK: &str = "/api/platform-admin/customers/{blocked_user_id}/block";
const OUTSIDER_UNBLOCK: &str = "/api/platform-admin/customers/{outsider_user_id}/unblock";
const OWNER_BLOCK: &str = "/api/platform-admin/customers/{owner_user_id}/block";

/// `blockedAt` of customer `id` as the platform admin's customer list shows it (`None` = null).
async fn listed_blocked_at(built: &Built, id: Uuid) -> Option<String> {
    let list = call(built, Some(Who::Admin), "GET", CUSTOMERS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    let json = list.json();
    let item = json["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["id"].as_str() == Some(id.to_string().as_str()))
        .unwrap_or_else(|| panic!("customer {id} is not in the list: {json}"))
        .clone();
    item["blockedAt"].as_str().map(str::to_string)
}

/// Does the customer's stored blocked_at equal [`FIRST_BLOCK`]?
async fn blocked_at_is_first_block(built: &Built, id: Uuid) -> bool {
    scalar(
        built,
        &format!(
            "SELECT (blocked_at = TIMESTAMPTZ '{FIRST_BLOCK}')::text FROM app_users WHERE id = '{id}'"
        ),
    )
    .await
        == "true"
}

/// Is the customer's stored blocked_at a time of the last minute (a block that just happened)?
async fn blocked_at_is_just_now(built: &Built, id: Uuid) -> bool {
    scalar(
        built,
        &format!(
            "SELECT coalesce(blocked_at > NOW() - interval '1 minute' AND blocked_at <= NOW(), false)::text FROM app_users WHERE id = '{id}'"
        ),
    )
    .await
        == "true"
}

async fn set_blocked_at_to_first_block(built: &Built, id: Uuid) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "admin-suite-probe")
        .await
        .unwrap();
    client
        .execute(
            &format!(
                "UPDATE app_users SET blocked_at = TIMESTAMPTZ '{FIRST_BLOCK}' WHERE id = '{id}'"
            ),
            &[],
        )
        .await
        .unwrap();
}

/// What a second block shows from outside: the same 204 and empty body, the original time in the
/// customer list and in the row, no audit row, and the Keycloak traffic of a first block (an admin
/// token and the disable call, again).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn blocking_an_already_blocked_customer_keeps_the_first_time_and_changes_nothing_else() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let blocked = built.fixture.as_ref().unwrap().id("blocked_user_id");
    let listed_before = listed_blocked_at(&built, blocked)
        .await
        .expect("the fixture user is listed as blocked");
    assert!(
        listed_before.starts_with("2025-01-01T00:00:00"),
        "{listed_before}"
    );
    let audit_before = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    built.app.stub.clear_admin_calls();

    for round in 1..=2 {
        let again = call(&built, Some(Who::Admin), "POST", BLOCKED_USER_BLOCK, None).await;
        assert_eq!(
            again.status,
            StatusCode::NO_CONTENT,
            "round {round}: {}",
            again.text()
        );
        assert!(again.text().is_empty(), "round {round}: {}", again.text());
        assert_eq!(
            listed_blocked_at(&built, blocked).await.as_deref(),
            Some(listed_before.as_str()),
            "round {round}: the customer list shows the first time"
        );
        assert!(
            blocked_at_is_first_block(&built, blocked).await,
            "round {round}: the stored time is the first one"
        );
        assert_eq!(
            scalar(&built, "SELECT count(*)::text FROM audit_log").await,
            audit_before,
            "round {round}: no audit row"
        );
        let calls: Vec<String> = built
            .app
            .stub
            .admin_calls()
            .iter()
            .map(|c| format!("{} {}", c.method, c.path.rsplit('/').next().unwrap_or("")))
            .collect();
        assert_eq!(calls.len(), 2 * round, "round {round}: {calls:?}");
        assert!(
            calls[2 * round - 2].starts_with("POST token")
                && calls[2 * round - 1].starts_with("PUT "),
            "round {round}: {calls:?}"
        );
    }
}

/// A customer who was never blocked gets a new time; unblocking clears it and the next block sets
/// another new one (not the first block's).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_of_a_never_blocked_customer_sets_the_time_and_an_unblock_then_block_sets_a_new_one()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    assert_eq!(listed_blocked_at(&built, outsider).await, None);

    let first = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(first.status, StatusCode::NO_CONTENT, "{}", first.text());
    assert!(
        blocked_at_is_just_now(&built, outsider).await,
        "a first block sets now()"
    );
    assert!(listed_blocked_at(&built, outsider).await.is_some());

    // make the first time old and fixed, then block again: kept
    set_blocked_at_to_first_block(&built, outsider).await;
    let second = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(second.status, StatusCode::NO_CONTENT, "{}", second.text());
    assert!(blocked_at_is_first_block(&built, outsider).await);

    // unblock clears the column ...
    let unblocked = call(&built, Some(Who::Admin), "POST", OUTSIDER_UNBLOCK, None).await;
    assert_eq!(
        unblocked.status,
        StatusCode::NO_CONTENT,
        "{}",
        unblocked.text()
    );
    assert_eq!(listed_blocked_at(&built, outsider).await, None);
    assert_eq!(
        scalar(
            &built,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true"
    );
    // ... so the next block starts a NEW time, not the old one
    let third = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(third.status, StatusCode::NO_CONTENT, "{}", third.text());
    assert!(
        blocked_at_is_just_now(&built, outsider).await,
        "the cycle ends with a new time"
    );
    assert!(!blocked_at_is_first_block(&built, outsider).await);
}

/// Four blocks at once of a customer blocked a long time ago: all answer 204 and every one of
/// them leaves the first time in place (the UPDATE is conditional in itself, no read-then-write
/// between two connections). The same four on a customer never blocked leave one time, set now.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_blocks_of_one_customer_leave_one_time_and_the_first_one_wins() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");

    // never blocked
    let answers = futures_util::future::join_all(
        (0..4).map(|_| call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None)),
    )
    .await;
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    }
    assert!(blocked_at_is_just_now(&built, outsider).await);
    let settled = listed_blocked_at(&built, outsider).await;
    assert!(settled.is_some());

    // blocked long ago: nobody moves it
    set_blocked_at_to_first_block(&built, outsider).await;
    let answers = futures_util::future::join_all(
        (0..4).map(|_| call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None)),
    )
    .await;
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    }
    assert!(
        blocked_at_is_first_block(&built, outsider).await,
        "four concurrent blocks left the first time alone"
    );
}

/// The race itself, without luck: a block's UPDATE is held at the row's lock while another session
/// writes the first block time and commits. The held statement must then keep that time. A block
/// that read the column first and wrote after (or one that writes unconditionally) overwrites it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_held_at_the_row_lock_keeps_the_time_a_competing_block_committed_meanwhile() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-rival").await.unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher").await.unwrap();

    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM app_users WHERE id = '{outsider}' FOR UPDATE;"
        ))
        .await
        .unwrap();

    let block = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None);
    let rival_commits = async {
        // wait (bounded, generously) until the handler's UPDATE is queued behind the lock
        let waited = wait_for_a_queued_statement(&watcher, "UPDATE app_users SET blocked_at").await;
        // always release the lock, so that a failed wait cannot hang the block
        rival
            .batch_execute(&format!(
                "UPDATE app_users SET blocked_at = TIMESTAMPTZ '{FIRST_BLOCK}' WHERE id = '{outsider}'; COMMIT;"
            ))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the block's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(block, rival_commits);
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    assert!(
        blocked_at_is_first_block(&built, outsider).await,
        "the block that waited kept the time the other block committed"
    );
}

/// VEZHA-163: the owner gate reads `blocked_at IS NOT NULL`, not its value, so a repeated block
/// changes nothing for it: after one and after two blocks a blocked owner's join is refused like a
/// wrong code (and the owner's own web request with 0x00010017).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_owner_gate_still_refuses_an_owner_who_was_blocked_twice() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let enrollment = crate::fake_agent::Enrollment::start(&built.app.state).await;
    let client = enrollment.client().await;
    let cluster = built.fixture.as_ref().unwrap().id("cluster_id");
    let servers_before = scalar(
        &built,
        "SELECT count(*)::text FROM servers WHERE cluster_id = '{cluster_id}'",
    )
    .await;
    let join = || crate::proto::v1::JoinWithOtpRequest {
        otp: "222222".to_string(),
        cluster_id: cluster.to_string(),
        hostname: "joiner-01".to_string(),
        os: "linux".to_string(),
        os_version: "6.1".to_string(),
        arch: "x86_64".to_string(),
    };

    for round in 1..=2 {
        let blocked = call(&built, Some(Who::Admin), "POST", OWNER_BLOCK, None).await;
        assert_eq!(
            blocked.status,
            StatusCode::NO_CONTENT,
            "round {round}: {}",
            blocked.text()
        );
        let refused = client
            .join_with_otp(join())
            .await
            .expect_err("a blocked owner may not enrol servers");
        assert_eq!(
            format!("{:?} {}", refused.code(), refused.message()),
            "NotFound [0x000C0002] Invalid or expired OTP",
            "round {round}"
        );
        let own = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
        assert_eq!(
            (own.status, code_of(&own).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00010017")),
            "round {round}"
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM servers WHERE cluster_id = '{cluster_id}'"
        )
        .await,
        servers_before,
        "no server was enrolled"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT attempts::text FROM cluster_join_otps WHERE cluster_id = '{cluster_id}'"
        )
        .await,
        "0",
        "the refusal took no attempt from the stored code"
    );
}

/// The Keycloak calls a handler made, as `METHOD last-path-segment` (`POST token`, `PUT <user>`:
/// a user id is shown as `<user>`, so the calls about two customers compare equal).
fn keycloak_calls(built: &Built) -> Vec<String> {
    built
        .app
        .stub
        .admin_calls()
        .iter()
        .map(|c| {
            let last = c.path.rsplit('/').next().unwrap_or("");
            let last = if Uuid::parse_str(last).is_ok() {
                "<user>"
            } else {
                last
            };
            format!("{} {last}", c.method)
        })
        .collect()
}

/// Run `POST route` as the platform admin while its UPDATE is held at the row lock of customer
/// `id` by another session; once the handler's UPDATE (a statement starting with
/// `waiting_statement`) is queued behind the lock, the other session runs `rival_sql` and commits.
/// Deterministic: the order of the two writers is fixed by the lock, not by timing. The lock is
/// always released, so a failed wait cannot hang the handler.
async fn answer_held_at_the_row_lock(
    built: &Built,
    id: Uuid,
    route: &str,
    waiting_statement: &str,
    rival_sql: &str,
) -> crate::http_harness::HttpResponse {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-rival").await.unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher").await.unwrap();
    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM app_users WHERE id = '{id}' FOR UPDATE;"
        ))
        .await
        .unwrap();
    let request = call(built, Some(Who::Admin), "POST", route, None);
    let rival_commits = async {
        let waited = wait_for_a_queued_statement(&watcher, waiting_statement).await;
        rival
            .batch_execute(&format!("{rival_sql}; COMMIT;"))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the handler's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(request, rival_commits);
    answer
}

/// A second block that meets a failing Keycloak answers exactly what a first block answers in the
/// same situation (status, content type, body), makes the same calls, and still leaves the first
/// time in the row (VEZHA-80: a failing Keycloak writes nothing, for a first block either).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_repeated_block_meets_a_failing_keycloak_like_a_first_block_and_keeps_the_first_time() {
    assert_clean_environment();
    for mode in [
        AdminMode::TokenStatus(500),
        AdminMode::TokenStatus(401),
        AdminMode::UsersStatus(500),
        AdminMode::UsersStatus(404),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let fixture = built.fixture.as_ref().unwrap();
        let (blocked, outsider) = (
            fixture.id("blocked_user_id"),
            fixture.id("outsider_user_id"),
        );
        built.app.stub.set_admin_mode(mode);

        built.app.stub.clear_admin_calls();
        let first = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
        let first_calls = keycloak_calls(&built);
        built.app.stub.clear_admin_calls();
        let repeated = call(&built, Some(Who::Admin), "POST", BLOCKED_USER_BLOCK, None).await;
        let repeated_calls = keycloak_calls(&built);

        assert_eq!(
            (repeated.status, repeated.text()),
            (first.status, first.text()),
            "{mode:?}: the answer of a repeated block"
        );
        assert_eq!(
            repeated.headers.get("content-type"),
            first.headers.get("content-type"),
            "{mode:?}: content type"
        );
        assert_eq!(
            repeated_calls, first_calls,
            "{mode:?}: the Keycloak traffic"
        );
        assert!(
            blocked_at_is_first_block(&built, blocked).await,
            "{mode:?}: the first time survived the failed repeat"
        );
        // VEZHA-80: Keycloak first. A Keycloak 404 counts as success (the row follows); every
        // failure writes nothing.
        if mode == AdminMode::UsersStatus(404) {
            assert!(
                blocked_at_is_just_now(&built, outsider).await,
                "{mode:?}: the first block of the other customer is written after Keycloak's 404"
            );
        } else {
            assert_eq!(
                scalar(
                    &built,
                    "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
                )
                .await,
                "true",
                "{mode:?}: the first block of the other customer was NOT written, Keycloak failed"
            );
        }
    }
}

/// A deleted customer is not blockable: 404 with no Keycloak call, and its blocked_at (whatever it
/// had, set or null) is neither set nor refreshed. The conditional UPDATE keeps `deleted_at IS NULL`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_customer_is_not_found_by_a_block_and_its_blocked_at_is_left_alone() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let deleted = built.fixture.as_ref().unwrap().id("deleted_user_id");
    let route = "/api/platform-admin/customers/{deleted_user_id}/block";

    for blocked_before in [false, true] {
        if blocked_before {
            set_blocked_at_to_first_block(&built, deleted).await;
        }
        built.app.stub.clear_admin_calls();
        let answer = call(&built, Some(Who::Admin), "POST", route, None).await;
        assert_eq!(
            (answer.status, code_of(&answer).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080022")),
            "blocked before: {blocked_before}: {}",
            answer.text()
        );
        assert!(
            keycloak_calls(&built).is_empty(),
            "blocked before: {blocked_before}: no Keycloak call"
        );
        let stored = scalar(
            &built,
            "SELECT coalesce(blocked_at::text, 'null') FROM app_users WHERE id = '{deleted_user_id}'",
        )
        .await;
        if blocked_before {
            assert!(blocked_at_is_first_block(&built, deleted).await, "{stored}");
        } else {
            assert_eq!(stored, "null");
        }
    }
}

/// Three interleavings of a block and the writer it meets at the row lock, fixed by the lock:
/// (a) the customer is deleted while the block waits: the re-checked WHERE no longer matches, 404,
/// no Keycloak call, no time set; (b) an unblock commits while the block waits: the block starts
/// a NEW time (the column was cleared); (c) a block commits while an unblock waits: the unblock
/// clears it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_and_the_writer_it_waits_for_leave_a_coherent_row() {
    assert_clean_environment();
    const BLOCK_SQL: &str = "UPDATE app_users SET blocked_at = COALESCE";
    const UNBLOCK_SQL: &str = "UPDATE app_users SET blocked_at = NULL";

    // (a) deleted meanwhile
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    built.app.stub.clear_admin_calls();
    let answer = answer_held_at_the_row_lock(
        &built,
        outsider,
        CUSTOMER_BLOCK,
        BLOCK_SQL,
        &format!("UPDATE app_users SET deleted_at = NOW() WHERE id = '{outsider}'"),
    )
    .await;
    assert_eq!(
        (answer.status, code_of(&answer).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x00080022")),
        "(a) {}",
        answer.text()
    );
    // VEZHA-80: the identity provider is asked BEFORE the row is written, so a customer deleted
    // between the read and the write (here by an outside session; the handlers' own deletes
    // are serialised by the per-customer lock) is the 404 AFTER the Keycloak calls
    assert_eq!(
        keycloak_calls(&built),
        vec!["POST token".to_string(), "PUT <user>".to_string()],
        "(a) Keycloak was asked first"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true",
        "(a) a customer deleted while the block waited was not blocked"
    );

    // (b) unblocked meanwhile: the customer was blocked long ago, the rival clears it
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    set_blocked_at_to_first_block(&built, outsider).await;
    let answer = answer_held_at_the_row_lock(
        &built,
        outsider,
        CUSTOMER_BLOCK,
        BLOCK_SQL,
        &format!("UPDATE app_users SET blocked_at = NULL WHERE id = '{outsider}'"),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::NO_CONTENT,
        "(b) {}",
        answer.text()
    );
    assert!(
        blocked_at_is_just_now(&built, outsider).await,
        "(b) the block that waited for an unblock sets a new time, not the old one"
    );
    assert!(!blocked_at_is_first_block(&built, outsider).await, "(b)");

    // (c) blocked meanwhile: an unblock that waited for a block clears it
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    let answer = answer_held_at_the_row_lock(
        &built,
        outsider,
        OUTSIDER_UNBLOCK,
        UNBLOCK_SQL,
        &format!(
            "UPDATE app_users SET blocked_at = TIMESTAMPTZ '{FIRST_BLOCK}' WHERE id = '{outsider}'"
        ),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::NO_CONTENT,
        "(c) {}",
        answer.text()
    );
    assert_eq!(
        listed_blocked_at(&built, outsider).await,
        None,
        "(c) the unblock that waited for a block cleared the time"
    );
}

/// Blocks and unblocks of one customer at the same instant, repeated: every request answers 204 and
/// the row is always coherent (blocked_at is NULL, or a recent time that the list shows), never a
/// half state; a final block always leaves a time.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn blocks_racing_unblocks_leave_the_row_either_blocked_with_a_time_or_clear() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    for round in 0..8 {
        let answers = futures_util::future::join_all((0..6).map(|n| {
            let route = if n % 2 == 0 {
                CUSTOMER_BLOCK
            } else {
                OUTSIDER_UNBLOCK
            };
            call(&built, Some(Who::Admin), "POST", route, None)
        }))
        .await;
        for answer in &answers {
            assert_eq!(
                answer.status,
                StatusCode::NO_CONTENT,
                "round {round}: {}",
                answer.text()
            );
        }
        let listed = listed_blocked_at(&built, outsider).await;
        let stored_recent = blocked_at_is_just_now(&built, outsider).await;
        let stored_null = scalar(
            &built,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        )
        .await
            == "true";
        assert_eq!(
            (listed.is_some(), stored_recent, stored_null),
            (!stored_null, !stored_null, stored_null),
            "round {round}: the list and the row agree, and a set time is a recent one"
        );
    }
    let last = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(last.status, StatusCode::NO_CONTENT);
    assert!(blocked_at_is_just_now(&built, outsider).await);
}

/// Plain tier (no database): the SQL text of the block and unblock actions. A block keeps an
/// existing time in the one statement and only for a customer that is not deleted, and writes
/// after Keycloak is asked; an unblock clears the column. A regression to an unconditional
/// `SET blocked_at = NOW()` fails here without a database; the behaviour itself is pinned by the
/// DB tests above.
///
/// Stage 3 refactor r1 (P1): the three handlers share ONE skeleton, `customer_action`, so the
/// statements are scanned in its body (they were in the bodies of the handlers), where each is
/// the arm of one `match` and still written after the Keycloak calls.
#[test]
fn the_block_handler_keeps_an_existing_blocked_at_in_its_one_statement_and_unblock_clears_it() {
    let main = include_str!("main.rs").replace("\r\n", "\n");
    let from = main
        .find("async fn customer_action(")
        .expect("customer_action moved or renamed: point this guard at the new place");
    let rest = &main[from..];
    let skeleton = &rest[..rest
        .find("struct ServerDiskUsage")
        .expect("ServerDiskUsage no longer follows customer_action")];

    let update = skeleton
        .find("UPDATE app_users SET blocked_at = COALESCE(blocked_at, NOW()) \\\n")
        .expect("the block UPDATE must keep an existing blocked_at (VEZHA-89)");
    assert!(
        skeleton[update..].contains("WHERE id = $1 AND deleted_at IS NULL \\\n"),
        "the block UPDATE must leave a deleted customer alone"
    );
    assert_eq!(
        skeleton.matches("blocked_at = ").count(),
        2,
        "exactly two statements write blocked_at (the block and the unblock arm)"
    );
    let keycloak = skeleton
        .find("get_keycloak_admin_token")
        .expect("the Keycloak admin token call");
    assert!(
        update > keycloak,
        "the row is written after Keycloak answered (VEZHA-80)"
    );
    let unblock = skeleton
        .find("UPDATE app_users SET blocked_at = NULL \\\n")
        .expect("an unblock must clear the column, so the next block starts a new time");
    assert!(
        unblock > keycloak,
        "the unblock clears the column after Keycloak answered"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_customers_clusters_are_refused_to_their_members_and_kept_for_a_platform_admin() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    // VEZHA-81 (an orchestrator default pending the owner's veto): the cluster-scoped route
    // families a member uses, asked by the three member roles and by the outsider
    const FAMILIES: [(&str, &str, Option<&str>); 14] = [
        ("GET", "/api/clusters/{cluster_id}", None),
        ("GET", "/api/clusters/{cluster_id}/my-role", None),
        ("GET", "/api/clusters/{cluster_id}/members", None),
        ("GET", "/api/clusters/{cluster_id}/invitations", None),
        ("GET", "/api/clusters/{cluster_id}/servers", None),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}",
            None,
        ),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/license-assignments",
            None,
        ),
        ("GET", "/api/clusters/{cluster_id}/alert-rules", None),
        ("GET", "/api/clusters/{cluster_id}/alert-rule-groups", None),
        ("GET", "/api/clusters/{cluster_id}/process-favorites", None),
        ("GET", "/api/clusters/{cluster_id}/incidents", None),
        ("GET", "/api/clusters/{cluster_id}/stats", None),
        ("GET", "/api/clusters/{cluster_id}/audit", None),
        (
            "PUT",
            "/api/clusters/{cluster_id}",
            Some(r#"{"name":"fixture-cluster"}"#),
        ),
    ];
    let members = [Who::ClusterAdmin, Who::Manager, Who::Viewer];
    let counts = "SELECT (SELECT count(*) FROM clusters)::text || '/' || \
         (SELECT count(*) FROM servers) || '/' || (SELECT count(*) FROM cluster_members) || '/' || \
         (SELECT count(*) FROM licenses) || '/' || (SELECT count(*) FROM app_users)";
    let rows_before = scalar(&built, counts).await;
    // answers a member gets while the owner is active, for the comparison after the delete
    let mut before = Vec::new();
    for who in members {
        for (method, path, body) in FAMILIES {
            before.push(call(&built, Some(who), method, path, body).await);
        }
    }
    assert!(
        before
            .iter()
            .filter(|response| response.status == StatusCode::OK)
            .count()
            > members.len() * 4,
        "before the delete the members use the cluster"
    );
    let list_before = call(&built, Some(Who::Viewer), "GET", "/api/clusters", None).await;
    assert!(
        list_before.text().contains("fixture-cluster"),
        "{}",
        list_before.text()
    );
    // a BLOCKED owner changes nothing for the members (blocked stays as today)
    exec_sql(
        &built,
        "UPDATE app_users SET blocked_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let blocked = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}",
        None,
    )
    .await;
    assert_eq!(blocked.status, StatusCode::OK, "{}", blocked.text());
    exec_sql(
        &built,
        "UPDATE app_users SET blocked_at = NULL WHERE id = '{owner_user_id}'",
    )
    .await;
    let deleted = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        "/api/platform-admin/customers/{owner_user_id}",
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());

    // the owner itself is locked out ...
    let owner = call(&built, Some(Who::Owner), "GET", "/api/clusters", None).await;
    assert_eq!(
        (owner.status, code_of(&owner).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x00010016"))
    );
    // ... and its cluster, owned by a tombstoned account, is refused to every member exactly as
    // to an outsider (status, body and content type: nothing says why), on every family
    let (mut index, mut changed) = (0, 0);
    for who in members {
        for (method, path, body) in FAMILIES {
            let stranger = call(&built, Some(Who::Outsider), method, path, body).await;
            let member = call(&built, Some(who), method, path, body).await;
            assert_eq!(
                (member.status, member.text(), member.header("content-type")),
                (
                    stranger.status,
                    stranger.text(),
                    stranger.header("content-type")
                ),
                "{who:?} {method} {path} after the delete must read as the outsider's answer"
            );
            assert_ne!(
                member.status,
                StatusCode::OK,
                "{who:?} {method} {path} after the delete"
            );
            if before[index].status == StatusCode::OK {
                changed += 1;
            }
            index += 1;
        }
    }
    assert!(
        changed > members.len() * 4,
        "the delete changed the answer of the routes that worked before ({changed})"
    );
    let list_after = call(&built, Some(Who::Viewer), "GET", "/api/clusters", None).await;
    assert_eq!(list_after.status, StatusCode::OK);
    assert!(
        !list_after.text().contains("fixture-cluster"),
        "the cluster is gone from the member's list: {}",
        list_after.text()
    );
    // a platform admin keeps normal answers (inspection, licence work)
    for (method, path, body) in FAMILIES {
        let admin = call(&built, Some(Who::Admin), method, path, body).await;
        assert_eq!(
            admin.status,
            StatusCode::OK,
            "platform admin {method} {path}: {}",
            admin.text()
        );
    }
    // nothing was deleted, changed or moved by the access change (the delete wrote one mark)
    assert_eq!(
        scalar(&built, counts).await,
        rows_before,
        "clusters / servers / members / licences / users: the same rows"
    );
    // restoring the customer (clearing the mark) restores the access with the next request
    exec_sql(
        &built,
        "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
    )
    .await;
    for who in members {
        let restored = call(&built, Some(who), "GET", "/api/clusters/{cluster_id}", None).await;
        assert_eq!(
            restored.status,
            StatusCode::OK,
            "{who:?}: {}",
            restored.text()
        );
    }
    exec_sql(
        &built,
        "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
    )
    .await;
    let member = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/servers",
        None,
    )
    .await;
    assert_eq!(member.status, StatusCode::FORBIDDEN, "{}", member.text());
    // and the platform admin's customer list no longer shows the owner
    let list = call(
        &built,
        Some(Who::Admin),
        "GET",
        "/api/platform-admin/customers?search=owner%40",
        None,
    )
    .await;
    let emails: Vec<String> = list.json()["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["email"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(
        emails,
        ["other-owner@vezha.test"],
        "the deleted owner is gone from the list"
    );
}

/// VEZHA-81, BERSERK fix batch 3: the WRITE routes of a deleted owner's cluster that mint
/// something outward (an invitation, a join code, a reconnect code) or change an invitation are
/// refused to its members exactly as to an outsider and write nothing; a platform admin keeps
/// them; and clearing / setting the mark takes effect on the very next request, in both
/// directions, with no cache in between (several flips in a row, no wait).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_write_routes_of_a_deleted_customers_cluster_are_refused_to_members_and_restore_is_immediate()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const WRITES: [(&str, &str, Option<&str>); 5] = [
        (
            "POST",
            "/api/clusters/{cluster_id}/members",
            Some(r#"{"email":"new.person@vezha.test","role":"Viewer"}"#),
        ),
        (
            "PUT",
            "/api/clusters/{cluster_id}/invitations/{invitation_id}",
            Some(r#"{"role":"Manager"}"#),
        ),
        (
            "DELETE",
            "/api/clusters/{cluster_id}/invitations/{invitation_id}",
            None,
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/generate-otp",
            None,
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/{server_id}/reconnect-otp",
            None,
        ),
    ];
    let writes = "SELECT (SELECT count(*) FROM cluster_invitations)::text || '/' || \
         (SELECT count(*) FROM cluster_join_otps) || '/' || \
         (SELECT count(*) FROM server_reconnect_otps) || '/' || \
         (SELECT count(*) FROM otps) || '/' || (SELECT count(*) FROM cluster_members) || '/' || \
         (SELECT string_agg(role, ',' ORDER BY id::text) FROM cluster_invitations)";
    let delete_owner = || {
        exec_sql(
            &built,
            "UPDATE app_users SET deleted_at = NOW() WHERE id = '{owner_user_id}'",
        )
    };
    let restore_owner = || {
        exec_sql(
            &built,
            "UPDATE app_users SET deleted_at = NULL WHERE id = '{owner_user_id}'",
        )
    };
    // while the owner is fine the cluster Admin uses them (the writes are real)
    for (method, path, body) in &WRITES[..1] {
        let ok = call(&built, Some(Who::ClusterAdmin), method, path, *body).await;
        assert!(ok.status.is_success(), "{method} {path}: {}", ok.text());
    }
    // flip the mark several times in a row and ask at once: the answer follows the mark
    for round in 0..3 {
        delete_owner().await;
        let refused = call(
            &built,
            Some(Who::ClusterAdmin),
            "GET",
            "/api/clusters/{cluster_id}",
            None,
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "round {round} deleted"
        );
        restore_owner().await;
        let back = call(
            &built,
            Some(Who::ClusterAdmin),
            "GET",
            "/api/clusters/{cluster_id}",
            None,
        )
        .await;
        assert_eq!(
            back.status,
            StatusCode::OK,
            "round {round} restored at once: {}",
            back.text()
        );
    }
    delete_owner().await;
    let state_before = scalar(&built, writes).await;
    for who in [Who::ClusterAdmin, Who::Manager, Who::Viewer] {
        for (method, path, body) in WRITES {
            let stranger = call(&built, Some(Who::Outsider), method, path, body).await;
            let member = call(&built, Some(who), method, path, body).await;
            assert_eq!(
                (member.status, member.text(), member.header("content-type")),
                (
                    stranger.status,
                    stranger.text(),
                    stranger.header("content-type")
                ),
                "{who:?} {method} {path} reads as the outsider's answer"
            );
            assert!(
                !member.status.is_success(),
                "{who:?} {method} {path}: {}",
                member.text()
            );
        }
    }
    assert_eq!(
        scalar(&built, writes).await,
        state_before,
        "no invitation, join code, reconnect code or member was written or changed"
    );
    // a platform admin keeps the routes while the owner is deleted
    for (method, path, body) in [WRITES[3], WRITES[4], WRITES[1]] {
        let admin = call(&built, Some(Who::Admin), method, path, body).await;
        assert!(
            admin.status.is_success(),
            "platform admin {method} {path}: {} {}",
            admin.status,
            admin.text()
        );
    }
    // and the restore brings the member's write back at once
    restore_owner().await;
    let again = call(
        &built,
        Some(Who::ClusterAdmin),
        "POST",
        "/api/clusters/{cluster_id}/servers/generate-otp",
        None,
    )
    .await;
    assert!(again.status.is_success(), "{}", again.text());
}

/// `datetime::add_months` of the licence end date, read through the API.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_ends_the_calendar_months_after_it_starts() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (start, months, end) in [
        ("2020-01-31", 1, "2020-02-29"),
        ("2021-01-31", 1, "2021-02-28"),
        ("2020-03-31", 12, "2021-03-31"),
        ("2020-01-01", 0, "2020-01-01"),
    ] {
        let body = format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        );
        let created = call(&built, Some(Who::Admin), "POST", LICENSES, Some(&body)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        assert_eq!(created.json()["endDate"], end, "{start} + {months} months");
    }
}

/// VEZHA-130: `durationMonths` used to be cast with `as u32` and added to the start date with a
/// month addition that panicked out of range, so -1, i32::MIN and i32::MAX tore the connection
/// down without a response. The duration is limited to 0 to 1200 months now: anything else is a
/// 400 with a fixed text (the value is never echoed), nothing is written, and the router no
/// longer panics.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_duration_outside_the_range_is_a_400_and_writes_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let licenses_before = scalar(&built, "SELECT count(*)::text FROM licenses").await;
    let create = |months: i64| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"2020-01-01"}}"#
        )
    };
    let expected_text = "durationMonths must be between 0 and 1200";
    for months in [
        -1_i64,
        i64::from(i32::MIN),
        -1200,
        1201,
        4_000_000,
        i64::from(i32::MAX),
    ] {
        let outcome = std::panic::AssertUnwindSafe(call(
            &built,
            Some(Who::Admin),
            "POST",
            LICENSES,
            Some(&create(months)),
        ))
        .catch_unwind()
        .await;
        let refused = outcome.unwrap_or_else(|_| panic!("{months} months panicked the handler"));
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{months} months: {}",
            refused.text()
        );
        let body = refused.json();
        assert_eq!(body["code"], "0x0008003A", "{months} months");
        // one fixed text for every value: the input is never echoed
        assert_eq!(body["error"], expected_text, "{months} months");
    }
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM licenses").await,
        licenses_before,
        "a refused duration writes nothing"
    );
    // both ends of the range are accepted (0: a licence that ends the day it starts)
    for (months, end) in [(0, "2020-01-01"), (1200, "2120-01-01")] {
        let created = call(
            &built,
            Some(Who::Admin),
            "POST",
            LICENSES,
            Some(&create(months)),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        assert_eq!(created.json()["endDate"], end, "{months} months");
    }
}

/// VEZHA-130: a start date so late that start + duration leaves the supported dates (the year
/// 262142) is a 400 with its own code, not a panic; the last month that fits is accepted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_that_would_end_past_the_last_supported_date_is_a_400() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let licenses_before = scalar(&built, "SELECT count(*)::text FROM licenses").await;
    let create = |months: i64, start: &str| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        )
    };
    for (months, start) in [
        (12, "+262142-01-31"),
        (1, "+262142-12-31"),
        (1200, "+262100-01-01"),
    ] {
        let refused = call(
            &built,
            Some(Who::Admin),
            "POST",
            LICENSES,
            Some(&create(months, start)),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{months} months from {start}: {}",
            refused.text()
        );
        let body = refused.json();
        assert_eq!(body["code"], "0x0008003B", "{months} months from {start}");
        assert_eq!(body["error"], "license end date is out of range");
    }
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM licenses").await,
        licenses_before,
        "a refused end date writes nothing"
    );
    let created = call(
        &built,
        Some(Who::Admin),
        "POST",
        LICENSES,
        Some(&create(11, "+262142-01-31")),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.json()["endDate"], "+262142-12-31");
}

/// VEZHA-79: every boundary value of `durationMonths` through the real route, on the tip (the
/// defect itself, the `as u32` cast and the panicking month addition, was fixed by VEZHA-130
/// and nothing here panics). Three kinds of answer, and in none of the refusals is a row
/// written: the handler's own 400 for a number outside 0 to 1200 (code 0x0008003A, one fixed
/// text, the value is never echoed); the extractor's text/plain 422 for what is not an `i32`
/// at all (a number past the `i32` range, a fraction, a string, `null`, a boolean, an array,
/// an object, no field), which runs before the handler and so before authentication (the serde
/// message named the value; since VEZHA-64 (6) the answer is the envelope `0x00FF0013` with a
/// fixed text and the framework wording is dropped); and the 201 of the range 0 to 1200 with an end date that equals the
/// one Postgres computes for the same month addition (the arithmetic the licence has always
/// had: the day is clamped to the end of a shorter month).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_boundary_of_a_licence_duration_is_answered_and_none_panics() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let count = || scalar(&built, "SELECT count(*)::text FROM licenses");
    let body_with = |duration: &str| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{duration},"startDate":"2020-01-01"}}"#
        )
    };
    let post = |who: Option<Who>, body: String| {
        let built = &built;
        async move {
            std::panic::AssertUnwindSafe(call(built, who, "POST", LICENSES, Some(&body)))
                .catch_unwind()
                .await
                .unwrap_or_else(|_| panic!("the handler panicked on {body}"))
        }
    };
    let before = count().await;

    // 1. outside the range: the handler's 400, the same body for every value
    for months in ["-1", "-2147483648", "1201", "1202", "4000000", "2147483647"] {
        let refused = post(Some(Who::Admin), body_with(months)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{months}");
        assert_eq!(
            refused.json(),
            serde_json::json!({
                "code": "0x0008003A",
                "error": "durationMonths must be between 0 and 1200"
            }),
            "{months}"
        );
    }

    // 2. not an i32: the extractor's text/plain 422 (the serde message, which names the value)
    for (duration, message) in [
        (
            "2147483648",
            "invalid value: integer `2147483648`, expected i32",
        ),
        (
            "-2147483649",
            "invalid value: integer `-2147483649`, expected i32",
        ),
        (
            "9223372036854775807",
            "invalid value: integer `9223372036854775807`, expected i32",
        ),
        (
            "-9223372036854775808",
            "invalid value: integer `-9223372036854775808`, expected i32",
        ),
        (
            "18446744073709551615",
            "invalid value: integer `18446744073709551615`, expected i32",
        ),
        ("1e30", "invalid type: floating point `1e+30`, expected i32"),
        ("1.5", "invalid type: floating point `1.5`, expected i32"),
        ("12.0", "invalid type: floating point `12.0`, expected i32"),
        ("\"12\"", "invalid type: string \"12\", expected i32"),
        ("\"\"", "invalid type: string \"\", expected i32"),
        ("null", "invalid type: null, expected i32"),
        ("true", "invalid type: boolean `true`, expected i32"),
        ("[12]", "invalid type: sequence, expected i32"),
        ("{}", "invalid type: map, expected i32"),
    ] {
        let refused = post(Some(Who::Admin), body_with(duration)).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{duration}: {}",
            refused.text()
        );
        // VEZHA-64 (6), stage 1 of run 2: the framework text is dropped; the answer is the
        // envelope with the fixed code and text (the serde message, which named the value, is gone)
        assert_eq!(
            refused.header("content-type"),
            Some("application/json"),
            "{duration}"
        );
        assert_eq!(
            refused.json(),
            serde_json::json!({
                "code": "0x00FF0013",
                "error": "the request body does not fit the route"
            }),
            "{duration}: {}",
            refused.text()
        );
        let text = refused.text();
        assert!(
            !text.contains(message) && !text.contains("Failed to deserialize"),
            "{duration}: {text}"
        );
    }
    let absent = post(
        Some(Who::Admin),
        r#"{"customerId":"{owner_user_id}","level":"Total","startDate":"2020-01-01"}"#.to_string(),
    )
    .await;
    assert_eq!(absent.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(code_of(&absent).as_deref(), Some("0x00FF0013"));
    assert!(
        !absent.text().contains("durationMonths")
            && !absent.text().contains("Failed to deserialize"),
        "{}",
        absent.text()
    );

    // 3. the checks around it keep their order: authentication first, then the level, then the
    // duration (before any database access: an unknown customer does not matter), then the
    // customer
    let anonymous = post(None, body_with("-1")).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_ne!(code_of(&anonymous).as_deref(), Some("0x0008003A"));
    let owner = post(Some(Who::Owner), body_with("-1")).await;
    assert_eq!(owner.status, StatusCode::FORBIDDEN);
    assert_ne!(code_of(&owner).as_deref(), Some("0x0008003A"));
    let bad_level = post(
        Some(Who::Admin),
        r#"{"customerId":"{owner_user_id}","level":"Platinum","durationMonths":-1,"startDate":"2020-01-01"}"#.to_string(),
    )
    .await;
    assert_eq!(bad_level.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_of(&bad_level).as_deref(), Some("0x0008002A"));
    let unknown_customer_bad_duration = post(
        Some(Who::Admin),
        r#"{"customerId":"00000000-0000-4000-8000-00000000dead","level":"Total","durationMonths":1201,"startDate":"2020-01-01"}"#.to_string(),
    )
    .await;
    assert_eq!(
        unknown_customer_bad_duration.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        code_of(&unknown_customer_bad_duration).as_deref(),
        Some("0x0008003A")
    );
    let unknown_customer = post(
        Some(Who::Admin),
        r#"{"customerId":"00000000-0000-4000-8000-00000000dead","level":"Total","durationMonths":12,"startDate":"2020-01-01"}"#.to_string(),
    )
    .await;
    assert_eq!(unknown_customer.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_of(&unknown_customer).as_deref(), Some("0x00080092"));

    assert_eq!(count().await, before, "no refusal wrote a licence");

    // 4. inside the range: 201, the stored row and the answer agree, and the end date is the
    // one Postgres computes (and the literal that was always the answer)
    let valid = [
        (0, "2020-06-15", "2020-06-15"),
        (1, "2020-01-01", "2020-02-01"),
        (1, "2020-01-31", "2020-02-29"),
        (1, "2021-01-31", "2021-02-28"),
        (2, "2020-12-31", "2021-02-28"),
        (12, "2020-02-29", "2021-02-28"),
        (24, "2020-02-29", "2022-02-28"),
        (48, "2020-02-29", "2024-02-29"),
        (1199, "2020-01-01", "2119-12-01"),
        (1200, "2020-01-01", "2120-01-01"),
        (1200, "2020-02-29", "2120-02-29"),
    ];
    for (months, start, end) in valid {
        let body = format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months},"startDate":"{start}"}}"#
        );
        let created = post(Some(Who::Admin), body).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{months} from {start}: {}",
            created.text()
        );
        let json = created.json();
        assert_eq!(json["durationMonths"], months, "{months} from {start}");
        assert_eq!(json["startDate"], start, "{months} from {start}");
        assert_eq!(json["endDate"], end, "{months} from {start}");
        let id = json["id"].as_str().expect("the id");
        let stored = scalar(
            &built,
            &format!(
                "SELECT duration_months::text || ' ' || start_date::text || ' ' || end_date::text FROM licenses WHERE id = '{id}'"
            ),
        )
        .await;
        assert_eq!(stored, format!("{months} {start} {end}"), "the stored row");
        let postgres = scalar(
            &built,
            &format!("SELECT (DATE '{start}' + interval '{months} months')::date::text"),
        )
        .await;
        assert_eq!(
            postgres, end,
            "Postgres adds {months} months to {start} the same way"
        );
    }
    assert_eq!(
        count().await,
        (before.parse::<usize>().unwrap() + valid.len()).to_string(),
        "one row per accepted licence"
    );
}

/// VEZHA-101: a licence created without a start date (the field absent, or `null`) starts TOMORROW
/// in UTC: the day after the database's today (VEZHA-180), and the database of this test runs in
/// UTC, so that is the UTC date. The expected day is read from the database clock before and after
/// the call and either is accepted (a run across UTC midnight cannot flake); the stored row and the
/// end date agree. No snapshot: the date moves every day, the assertion pins the rule instead.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_without_a_start_date_starts_tomorrow_in_utc() {
    assert_clean_environment();
    let built =
        build_database_app_in_zone(&SUITE, Env::Plain, &TestDirs::create(), Some("UTC")).await;
    let utc_tomorrow = || {
        scalar(
            &built,
            "SELECT ((now() AT TIME ZONE 'UTC')::date + 1)::text",
        )
    };
    for body in [
        r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12}"#,
        r#"{"customerId":"{owner_user_id}","level":"Total","durationMonths":12,"startDate":null}"#,
    ] {
        let before = utc_tomorrow().await;
        let created = call(&built, Some(Who::Admin), "POST", LICENSES, Some(body)).await;
        let after = utc_tomorrow().await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{body}: {}",
            created.text()
        );
        let json = created.json();
        let start = json["startDate"].as_str().expect("the start date");
        assert!(
            start == before || start == after,
            "{body}: the start must be tomorrow in UTC ({before} or {after}), got {start}"
        );
        let id = json["id"].as_str().expect("the id");
        let stored = scalar(
            &built,
            &format!("SELECT start_date::text FROM licenses WHERE id = '{id}'"),
        )
        .await;
        assert_eq!(stored, start, "{body}: the stored start date");
        let end = scalar(
            &built,
            &format!("SELECT (DATE '{start}' + interval '12 months')::date::text"),
        )
        .await;
        assert_eq!(json["endDate"], end.as_str(), "{body}: the end date");
    }
}

/// VEZHA-79 (QA): the start date is the other input of the end-date arithmetic. Every form of it
/// (absent, `null`, the far past, the first and last supported dates, text that is not a date)
/// through the real route, with every level and with durations at the ends of the range: no
/// panic and no 500, and a 201 stores exactly the end date Postgres adds for the same months.
/// Nothing here depends on the clock: the default start (tomorrow) is read back from the answer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_start_date_form_of_a_licence_is_answered_without_a_panic_or_a_500() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let count = || scalar(&built, "SELECT count(*)::text FROM licenses");
    let post = |body: String| {
        let built = &built;
        async move {
            std::panic::AssertUnwindSafe(call(
                built,
                Some(Who::Admin),
                "POST",
                LICENSES,
                Some(&body),
            ))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| panic!("the handler panicked on {body}"))
        }
    };
    let with = |level: &str, months: i64, start: &str| {
        format!(
            r#"{{"customerId":"{{owner_user_id}}","level":"{level}","durationMonths":{months},{start}}}"#
        )
    };
    let before = count().await.parse::<usize>().unwrap();
    let mut accepted = 0usize;

    // 1. no start date at all, or `null`: the database's tomorrow; the end date is Postgres's
    for (months, start) in [
        (0, ""),
        (1, ""),
        (12, ""),
        (1200, ""),
        (0, r#""startDate":null"#),
        (1200, r#""startDate":null"#),
    ] {
        let body = if start.is_empty() {
            format!(
                r#"{{"customerId":"{{owner_user_id}}","level":"Total","durationMonths":{months}}}"#
            )
        } else {
            with("Total", months, start)
        };
        let created = post(body).await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "{months} {start}: {}",
            created.text()
        );
        let json = created.json();
        let start_date = json["startDate"]
            .as_str()
            .expect("the start date")
            .to_string();
        let postgres = scalar(
            &built,
            &format!("SELECT (DATE '{start_date}' + interval '{months} months')::date::text"),
        )
        .await;
        assert_eq!(
            json["endDate"],
            postgres.as_str(),
            "{months} months from the default start"
        );
        let tomorrow = scalar(&built, "SELECT (CURRENT_DATE + 1)::text").await;
        let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
        assert!(
            start_date == tomorrow || start_date == today,
            "the default start is the database's tomorrow: {start_date}"
        );
        accepted += 1;
    }

    // 2. dates in the past and at both ends of the supported range, with the ends of the
    // duration range: never a panic, never a 500; every 201 equals Postgres's own addition and
    // every 400 is one of the route's own codes
    for start in [
        "1900-01-01",
        "0001-01-01",
        "0000-01-01",
        "-0001-12-31",
        "-4712-01-01",
        "-4713-01-01",
        "-100000-01-01",
        "-262143-01-01",
        "-262143-12-31",
        "+262142-12-31",
        "+262142-12-30",
        "+262141-12-31",
        "+262142-01-01",
        "+262142-01-31",
        "9999-12-31",
        "+10000-01-31",
    ] {
        for months in [0, 1, 12, 13, 1199, 1200] {
            let body = with("Total", months, &format!(r#""startDate":"{start}""#));
            let answer = post(body).await;
            match answer.status {
                StatusCode::CREATED => {
                    accepted += 1;
                    let json = answer.json();
                    assert_eq!(json["startDate"], start, "{months} from {start}");
                    let id = json["id"].as_str().expect("the id");
                    // the stored row reads back (the answer was built from it)
                    assert_eq!(
                        scalar(
                            &built,
                            &format!("SELECT count(*)::text FROM licenses WHERE id = '{id}'")
                        )
                        .await,
                        "1"
                    );
                    // Postgres counts a date before year 1 as BC; the addition in days
                    // is the same, so compare only where the spelling is the same
                    if !start.starts_with('-')
                        && !start.starts_with('+')
                        && !start.starts_with("0000")
                    {
                        let postgres = scalar(
                            &built,
                            &format!(
                                "SELECT (DATE '{start}' + interval '{months} months')::date::text"
                            ),
                        )
                        .await;
                        // the route signs a year past 9999 (+10000-01-31), Postgres does not
                        let end = json["endDate"].as_str().expect("the end date");
                        assert_eq!(
                            end.trim_start_matches('+'),
                            postgres,
                            "{months} from {start}"
                        );
                    }
                }
                StatusCode::BAD_REQUEST => {
                    let code = code_of(&answer);
                    assert!(
                        matches!(code.as_deref(), Some("0x0008003B") | Some("0x0008002C")),
                        "{months} from {start}: {}",
                        answer.text()
                    );
                }
                other => panic!("{months} from {start}: {other} {}", answer.text()),
            }
        }
    }

    // 2b. a start before the first date Postgres can store (4714 BC) is the 400 of an
    // invalid start date (it was a 500 from the database: found by this test), the first
    // storable day is accepted
    for start in [
        "-4713-01-01",
        "-4713-11-23",
        "-100000-01-01",
        "-262143-01-01",
    ] {
        for months in [0, 1, 1200] {
            let refused = post(with("Total", months, &format!(r#""startDate":"{start}""#))).await;
            assert_eq!(
                refused.status,
                StatusCode::BAD_REQUEST,
                "{months} from {start}: {}",
                refused.text()
            );
            assert_eq!(
                refused.json(),
                serde_json::json!({"code": "0x0008002C", "error": "invalid start_date"}),
                "{months} from {start}"
            );
        }
    }
    // (Postgres's first date is 24 November 4714 BC, year -4713 in this notation)
    let earliest = post(with("Total", 1, r#""startDate":"-4713-11-24""#)).await;
    assert_eq!(earliest.status, StatusCode::CREATED, "{}", earliest.text());
    accepted += 1;

    // 3. the last supported start: 0 months fits, 1 month does not (the end-date code)
    let last = post(with("Total", 0, r#""startDate":"+262142-12-31""#)).await;
    assert_eq!(last.status, StatusCode::CREATED, "{}", last.text());
    accepted += 1;
    let one_more = post(with("Total", 1, r#""startDate":"+262142-12-31""#)).await;
    assert_eq!(one_more.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_of(&one_more).as_deref(), Some("0x0008003B"));
    let widest = post(with("Total", 1200, r#""startDate":"+262142-12-31""#)).await;
    assert_eq!(widest.status, StatusCode::BAD_REQUEST);
    assert_eq!(code_of(&widest).as_deref(), Some("0x0008003B"));

    // 4. text that is not a date is the route's 400 (0x0008002C), a non-string is the extractor's
    for bad in [
        r#""""#,
        r#""abc""#,
        r#""2020-13-01""#,
        r#""2020-02-30""#,
        r#""2019-02-29""#,
        r#""2020-01-01T00:00:00Z""#,
        r#""01/02/2020""#,
        r#""+262143-01-01""#,
        r#""-262144-01-01""#,
        r#""+9999999999999999999-01-01""#,
        r#""２０２０-01-01""#,
        r#""2020-01-01\u0000""#,
    ] {
        let answer = post(with("Total", 1, &format!(r#""startDate":{bad}"#))).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            answer.text()
        );
        assert_eq!(code_of(&answer).as_deref(), Some("0x0008002C"), "{bad}");
    }
    // the spellings the date reader is lenient about (chrono's `%m` took one digit; surrounding
    // blanks are not asked about here): whichever way it goes, never a panic and never a 500
    for odd in [r#""2020-1-1""#, r#"" 2020-01-01""#, r#""2020-01-01 ""#] {
        let answer = post(with("Total", 1, &format!(r#""startDate":{odd}"#))).await;
        match answer.status {
            StatusCode::CREATED => accepted += 1,
            StatusCode::BAD_REQUEST => {
                assert_eq!(code_of(&answer).as_deref(), Some("0x0008002C"), "{odd}")
            }
            other => panic!("{odd}: {other} {}", answer.text()),
        }
    }
    for bad in ["20200101", "true", "[]", "{}", "1.5"] {
        let answer = post(with("Total", 1, &format!(r#""startDate":{bad}"#))).await;
        assert_eq!(
            answer.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            answer.text()
        );
    }
    // VEZHA-94: an unauthenticated caller with a body that does not fit gets the 401 of the
    // route, not the extractor's text/plain 422 that names the value (the layer of
    // `auth_first.rs` answers it before the extractor's refusal leaves)
    let anonymous = call(
        &built,
        None,
        "POST",
        LICENSES,
        Some(&with("Total", 1, r#""startDate":true"#)),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.header("content-type"), Some("application/json"));
    assert_eq!(code_of(&anonymous).as_deref(), Some("0x00010023"));

    // 5. every level with the shortest and the longest duration: the level is stored as given
    for level in ["Total", "Level360", "Level720", "Free"] {
        for months in [0, 1200] {
            let created = post(with(level, months, r#""startDate":"2020-03-31""#)).await;
            assert_eq!(
                created.status,
                StatusCode::CREATED,
                "{level} {months}: {}",
                created.text()
            );
            assert_eq!(created.json()["level"], level);
            accepted += 1;
        }
    }
    // the two spellings the other licence routes know (360, 720) are not accepted here, nor
    // is any other text: the 400 of the level comes before the duration
    for level in ["360", "720", "total", "", "Platinum", "Total "] {
        let refused = post(with(level, 1, r#""startDate":"2020-03-31""#)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{level:?}");
        assert_eq!(
            code_of(&refused).as_deref(),
            Some("0x0008002A"),
            "{level:?}"
        );
    }

    // 6. the licences written are exactly the accepted ones
    let rows = count().await.parse::<usize>().unwrap();
    assert_eq!(
        rows,
        before + accepted,
        "the table holds one row per 201 and nothing else"
    );
}

/// VEZHA-79 (TL): the sibling route reads the start date with the same reader and writes it in
/// ONE statement (`ISSUE_LICENSE_SQL`), so a start before the first date Postgres can store
/// (24 November 4714 BC) reached the database there too and was a 500 `0x00FF0002`. It is the
/// route's own 400 `0x00080035` (the text of every other invalid start date), nothing is
/// written (not the licence, the assignment, the deactivation of the current one, the ingest
/// mode, the audit) and the first storable day is still issued. Every request runs under
/// `catch_unwind`: a panic would be a failed test, not a dead test run.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_start_date_before_4714_bc_is_refused_by_the_issue_route_and_nothing_is_written() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = issue_state(&built).await;
    let run = |path: &'static str, start: &str, end: &str| {
        let (built, start, end) = (&built, start.to_string(), end.to_string());
        async move {
            std::panic::AssertUnwindSafe(issue(built, path, "Total", &start, &end))
                .catch_unwind()
                .await
                .unwrap_or_else(|_| panic!("the handler panicked on {start}..{end}"))
        }
    };
    for (start, end) in [
        ("-4713-01-01", "2020-01-01"),
        ("-4713-11-23", "2020-01-01"),
        ("-4713-11-23", "-4713-11-23"),
        ("-100000-01-01", "2020-01-01"),
        ("-262143-01-01", "2020-01-01"),
        ("-262143-01-01", "-262143-01-01"),
        ("-262143-01-01", "-200000-01-01"),
        ("-262143-01-01", "+262142-12-31"),
    ] {
        for path in [ISSUE_LICENSE, ISSUE_DB_SERVER] {
            let refused = run(path, start, end).await;
            assert_eq!(
                refused.status,
                StatusCode::BAD_REQUEST,
                "{start}..{end}: {}",
                refused.text()
            );
            assert_eq!(
                refused.json(),
                serde_json::json!({"code": "0x00080035", "error": "invalid start_date"}),
                "{start}..{end}"
            );
            assert_eq!(
                issue_state(&built).await,
                before,
                "{start}..{end}: nothing was written"
            );
        }
    }
    // the other date refusals keep their own codes (the end date is read after the start date)
    let bad_end = run(ISSUE_LICENSE, "-4713-01-01", "soon").await;
    assert_eq!(code_of(&bad_end).as_deref(), Some("0x00080036"));
    let reversed = run(ISSUE_LICENSE, "2021-01-01", "-262143-01-01").await;
    assert_eq!(reversed.text(), END_BEFORE_START_BODY);
    assert_eq!(issue_state(&built).await, before, "still nothing written");

    // the first date Postgres can store is issued: a licence, an assignment, and the answer
    // reads back what was stored
    let first_day = run(ISSUE_LICENSE, "-4713-11-24", "2020-01-01").await;
    assert_eq!(
        first_day.status,
        StatusCode::CREATED,
        "{}",
        first_day.text()
    );
    let json = first_day.json();
    assert_eq!(json["startDate"], "-4713-11-24");
    assert_eq!(json["endDate"], "2020-01-01");
    let id = json["id"].as_str().expect("the id");
    assert_eq!(
        scalar(
            &built,
            &format!("SELECT start_date::text FROM licenses WHERE id = '{id}'"),
        )
        .await,
        "4714-11-24 BC"
    );
    assert_ne!(issue_state(&built).await, before, "the licence was written");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_licence_is_no_longer_the_servers_active_licence_in_the_admin_list() {
    assert_clean_environment();
    // Both go through the platform admin server list, which shows the licence
    // of the server's active assignment only while the licence is active and
    // not deleted.
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let level = |servers: &serde_json::Value| {
        servers
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "web-01")
            .unwrap()["activeLicenseLevel"]
            .clone()
    };
    let list = call(&built, Some(Who::Admin), "GET", SERVERS, None).await;
    assert_eq!(level(&list.json()), "Total");
    let deleted = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let list = call(&built, Some(Who::Admin), "GET", SERVERS, None).await;
    assert!(
        level(&list.json()).is_null(),
        "a deleted licence is no longer the server's active licence in the admin list"
    );
}

/// The administrator password of the configuration (`KEYCLOAK_ADMIN_PASSWORD`)
/// must end up in the password-grant form the backend POSTs to the identity
/// provider's master realm. The value is a made-up placeholder asserted here in
/// code; the snapshots show the form with the (empty, unconfigured) password
/// only, so no password-shaped literal is ever recorded.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_configured_keycloak_admin_password_reaches_the_admin_token_request() {
    assert_clean_environment();
    const PLACEHOLDER: &str = "placeholder-admin-pw-0123";
    let db = TestDb::create().await.expect("create the test database");
    let fixture = seed(&db).await;
    let app = TestApp::builder()
        .database(db)
        .config_value("KEYCLOAK_ADMIN_PASSWORD", PLACEHOLDER)
        .build()
        .await;
    let token = app.stub.mint(&token_spec(Who::Admin, Some(&fixture)));
    let response = app
        .fetch(
            TestRequest::new("POST", &fixture.resolve(CUSTOMER_BLOCK))
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::NO_CONTENT,
        "{}",
        response.text()
    );
    let calls = app.stub.admin_calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let form = &calls[0].body;
    for expected in [
        "grant_type=password".to_string(),
        "client_id=admin-cli".to_string(),
        "username=stub-admin".to_string(),
        format!("password={PLACEHOLDER}"),
    ] {
        assert!(
            form.split('&').any(|field| field == expected),
            "the token form lacks `{expected}`: {}",
            form.replace(PLACEHOLDER, "<placeholder>")
        );
    }
}

/// A deleted customer is dropped from the in-memory user cache (`users` and
/// `users_by_email`) AFTER the identity provider confirmed the deletion; when
/// Keycloak fails the cache keeps the tombstoned customer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_customer_evicts_it_from_the_in_memory_cache_only_when_keycloak_agrees() {
    assert_clean_environment();
    for (mode, evicted) in [
        (AdminMode::Ok, true),
        (AdminMode::UsersStatus(404), true),
        (AdminMode::UsersStatus(500), false),
        (AdminMode::TokenStatus(500), false),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
        // the outsider's own request puts it into the cache
        let own = call(&built, Some(Who::Outsider), "GET", "/api/clusters", None).await;
        assert_eq!(own.status, StatusCode::OK);
        {
            let store = built.app.state.store.read().await;
            assert!(
                store.users.contains_key(&outsider),
                "cached before the delete"
            );
        }
        built.app.stub.set_admin_mode(mode);
        let deleted = call(&built, Some(Who::Admin), "DELETE", CUSTOMER, None).await;
        let store = built.app.state.store.read().await;
        let email_cached = store.users_by_email.contains_key("outsider@vezha.test");
        assert_eq!(
            (store.users.contains_key(&outsider), email_cached),
            (!evicted, !evicted),
            "{mode:?}: the delete answered {} {}",
            deleted.status,
            deleted.text()
        );
    }
}

// ---- VEZHA-97: no pool connection is kept across the Keycloak calls ---------

/// Plain tier: in the one skeleton of the customer block / unblock / delete handlers
/// (`customer_action`) the connection is taken
/// ONCE, inside a block that has closed before the first Keycloak call, and is not taken again
/// (nothing after Keycloak needs the database: delete's eviction is the in-memory store). Keeping
/// the binding alive across the calls again (`let _pool_guard = pool.get().await?;` in the body of
/// the handler) fails here without a database; the behaviour is the DB tests below.
#[test]
fn the_customer_handlers_give_the_connection_back_before_the_first_keycloak_call() {
    let main = include_str!("main.rs").replace("\r\n", "\n");
    // Stage 3 refactor r1 (P1): the three handlers are one-line entries of `customer_action`, so
    // the skeleton is scanned once (it was the body of each handler), and each handler is
    // checked to delegate to it with its own action.
    for (handler, action) in [
        ("async fn admin_block_customer(", "CustomerAction::Block"),
        (
            "async fn admin_unblock_customer(",
            "CustomerAction::Unblock",
        ),
        ("async fn admin_delete_customer(", "CustomerAction::Delete"),
    ] {
        let from = main
            .find(handler)
            .unwrap_or_else(|| panic!("{handler} moved or renamed: point this guard at it"));
        let rest = &main[from..];
        let entry = &rest[..rest.find("\n}\n").unwrap()];
        assert!(
            entry.contains("customer_action(") && entry.contains(action),
            "{handler}: must hand over to customer_action with {action}"
        );
        assert!(
            !entry.contains("pool.get()") && !entry.contains("_pool_guard"),
            "{handler}: takes no connection of its own"
        );
    }
    {
        let (handler, next) = ("async fn customer_action(", "struct ServerDiskUsage");
        let from = main
            .find(handler)
            .unwrap_or_else(|| panic!("{handler} moved or renamed: point this guard at it"));
        let rest = &main[from..];
        let body = &rest[..rest
            .find(next)
            .unwrap_or_else(|| panic!("{next} no longer follows {handler}"))];
        assert!(
            !body.contains("_pool_guard"),
            "{handler}: a binding that lives to the end of the handler"
        );
        // VEZHA-80: the read before Keycloak is `customer_is_actionable` (its own connection,
        // given back on return); the handler takes ONE connection itself, for the UPDATE that
        // comes AFTER both Keycloak calls, inside a block that has closed by the end.
        assert_eq!(
            body.matches("pool.get()").count(),
            1,
            "{handler}: one connection, for the one UPDATE, taken after Keycloak"
        );
        let keycloak = body
            .find("get_keycloak_admin_token(")
            .unwrap_or_else(|| panic!("{handler}: the Keycloak admin token call"));
        let taken = body.find("pool.get()").unwrap();
        assert!(
            keycloak < taken,
            "{handler}: Keycloak is asked first, the row is written after"
        );
        assert!(
            body[taken..].contains("};"),
            "{handler}: the connection is taken inside a block that closes before the answer"
        );
        assert!(
            body.find("lock_customer_action(")
                .is_some_and(|lock| lock < keycloak),
            "{handler}: the per-customer lock is taken before Keycloak is asked"
        );
    }
    let helper_from = main
        .find("async fn customer_is_actionable(")
        .expect("customer_is_actionable moved or renamed");
    let helper = &main[helper_from..];
    let helper = &helper[..helper.find("\n}\n").unwrap()];
    assert_eq!(
        helper.matches("pool.get()").count(),
        1,
        "the read before Keycloak takes one connection and returns it with the answer"
    );
}

/// Runs `method route` as the platform admin with the stub's Keycloak call of `point` PARKED
/// (arrived, recorded, unanswered), and proves, while it is parked:
///
/// * the handler's UPDATE is NOT yet done (VEZHA-80: Keycloak first) and the Keycloak calls are those of the handler so far (the
///   order of effects: Keycloak, then database);
/// * another request that needs the database (the customer list) is served promptly;
/// * the handler keeps no share of the pool's connection: when the pool replaces its connection
///   meanwhile, the old one is released at once (a handler that kept its `PgConn` would keep it
///   open until Keycloak answered, up to 20 s);
///
/// and after the release: the answer, the row and the Keycloak traffic are those of an
/// unparked call.
async fn keycloak_call_parked_pins_no_connection(
    method: &str,
    route: &str,
    point: AdminHoldPoint,
    effect_sql: &str,
    expected_calls: [&str; 2],
) {
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let hold = built.app.stub.hold_admin_call(point);
    let request = call(&built, Some(Who::Admin), method, route, None);
    let parked = async {
        hold.reached().await;
        let label = format!("{method} {route}, {point:?} call parked");
        let calls = keycloak_calls(&built);
        let so_far = match point {
            AdminHoldPoint::Token => 1,
            AdminHoldPoint::User => 2,
        };
        assert_eq!(
            calls,
            expected_calls[..so_far].to_vec(),
            "{label}: Keycloak calls so far"
        );
        assert_eq!(
            scalar(&built, effect_sql).await,
            "false",
            "{label}: the row is written only after Keycloak answered (VEZHA-80)"
        );

        let listed = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            call(&built, Some(Who::Admin), "GET", CUSTOMERS, None),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: the customer list was not served within 3 s"));
        assert_eq!(listed.status, StatusCode::OK, "{label}: {}", listed.text());

        let pool = built
            .app
            .state
            .business_db
            .as_ref()
            .expect("a database app");
        // every connection of the pool is idle: a handler that kept its `PgConn` would hold a
        // place of the pool (and its connection) until Keycloak answered, up to 20 s
        assert_eq!(
            pool.stats().in_use,
            0,
            "{label}: a connection is still held (by the parked handler)"
        );
        let old = pool.generation();
        pool.force_reconnect().await;
        assert_eq!(
            pool.generation(),
            old + 1,
            "{label}: the pool replaced its connection"
        );
        assert_eq!(
            pool.stats().in_use,
            0,
            "{label}: nothing is held after the replacement either"
        );
        hold.release();
    };
    let (answer, ()) = tokio::join!(request, parked);
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text());
    assert_eq!(answer.text(), "", "the body of an unparked call");
    assert_eq!(
        keycloak_calls(&built),
        expected_calls.to_vec(),
        "Keycloak calls of the whole request"
    );
    assert_eq!(
        scalar(&built, effect_sql).await,
        "true",
        "the row after the request"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_block_parked_in_keycloak_holds_no_connection_and_the_database_stays_usable() {
    assert_clean_environment();
    for point in [AdminHoldPoint::Token, AdminHoldPoint::User] {
        keycloak_call_parked_pins_no_connection(
            "POST",
            CUSTOMER_BLOCK,
            point,
            "SELECT (blocked_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
            ["POST token", "PUT <user>"],
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unblock_parked_in_keycloak_holds_no_connection_and_the_database_stays_usable() {
    assert_clean_environment();
    for point in [AdminHoldPoint::Token, AdminHoldPoint::User] {
        keycloak_call_parked_pins_no_connection(
            "POST",
            CUSTOMER_UNBLOCK,
            point,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{blocked_user_id}'",
            ["POST token", "PUT <user>"],
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_delete_parked_in_keycloak_holds_no_connection_and_the_database_stays_usable() {
    assert_clean_environment();
    for point in [AdminHoldPoint::Token, AdminHoldPoint::User] {
        keycloak_call_parked_pins_no_connection(
            "DELETE",
            CUSTOMER,
            point,
            "SELECT (deleted_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
            ["POST token", "DELETE <user>"],
        )
        .await;
    }
}

// ---- VEZHA-80: the identity provider first, the database second -----------------------------

/// For block, unblock and delete and every failure mode of the stub's Keycloak admin API (token
/// endpoint 500 / 401, user call 500, provider unreachable): the answer is the identity-provider
/// failure (500), the row is UNCHANGED, and after the stub recovers the SAME request completes
/// (204, the row changed, the calls are the two of a first try). A delete is retried until it
/// completes and then answers 404 as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_customer_action_that_fails_in_keycloak_changes_nothing_and_its_retry_completes() {
    assert_clean_environment();
    let actions: [(&str, &str, &str, &str); 3] = [
        (
            "POST",
            CUSTOMER_BLOCK,
            "SELECT (blocked_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
            "PUT <user>",
        ),
        (
            "POST",
            CUSTOMER_UNBLOCK,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{blocked_user_id}'",
            "PUT <user>",
        ),
        (
            "DELETE",
            CUSTOMER,
            "SELECT (deleted_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
            "DELETE <user>",
        ),
    ];
    let modes = [
        AdminMode::TokenStatus(500),
        AdminMode::TokenStatus(401),
        AdminMode::UsersStatus(500),
        AdminMode::Unreachable,
    ];
    for (method, route, effect_sql, user_call) in actions {
        for mode in modes {
            let label = format!("{method} {route} with Keycloak {mode:?}");
            // a fresh app per try: `Unreachable` assumes an empty JWKS cache
            let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
            built.app.stub.set_admin_mode(mode);
            built.app.stub.clear_admin_calls();
            let failed = call(&built, Some(Who::Admin), method, route, None).await;
            assert_eq!(
                failed.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{label}: {}",
                failed.text()
            );
            assert!(code_of(&failed).is_some(), "{label}: {}", failed.text());
            assert_eq!(
                scalar(&built, effect_sql).await,
                "false",
                "{label}: nothing is stored after a Keycloak failure"
            );

            built.app.stub.set_admin_mode(AdminMode::Ok);
            built.app.stub.clear_admin_calls();
            let retried = call(&built, Some(Who::Admin), method, route, None).await;
            assert_eq!(
                retried.status,
                StatusCode::NO_CONTENT,
                "{label}, retried: {}",
                retried.text()
            );
            assert_eq!(
                scalar(&built, effect_sql).await,
                "true",
                "{label}: the retry completes the operation"
            );
            assert_eq!(
                keycloak_calls(&built),
                vec!["POST token".to_string(), user_call.to_string()],
                "{label}: the calls of the retry"
            );
            if method == "DELETE" {
                let again = call(&built, Some(Who::Admin), method, route, None).await;
                assert_eq!(
                    again.status,
                    StatusCode::NOT_FOUND,
                    "{label}: {}",
                    again.text()
                );
            }
        }
    }
}

/// Keycloak answers 404 for the user (it never knew it, or it is already gone): still a success
/// for the three operations, and the row follows (the retry of a delete whose first try died
/// between the two steps ends here).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_keycloak_404_still_lets_the_database_follow_for_block_unblock_and_delete() {
    assert_clean_environment();
    for (method, route, effect_sql) in [
        (
            "POST",
            CUSTOMER_BLOCK,
            "SELECT (blocked_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
        (
            "POST",
            CUSTOMER_UNBLOCK,
            "SELECT (blocked_at IS NULL)::text FROM app_users WHERE id = '{blocked_user_id}'",
        ),
        (
            "DELETE",
            CUSTOMER,
            "SELECT (deleted_at IS NOT NULL)::text FROM app_users WHERE id = '{outsider_user_id}'",
        ),
    ] {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        built.app.stub.set_admin_mode(AdminMode::UsersStatus(404));
        let answer = call(&built, Some(Who::Admin), method, route, None).await;
        assert_eq!(
            answer.status,
            StatusCode::NO_CONTENT,
            "{method} {route}: {}",
            answer.text()
        );
        assert_eq!(scalar(&built, effect_sql).await, "true", "{method} {route}");
    }
}

/// The guards stay in front and make no Keycloak call: yourself (400), another platform admin
/// (403), an unknown customer (404), a deleted one (404), for block / delete; unknown and deleted
/// for unblock. Nothing is stored.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_customer_action_guards_make_no_keycloak_call() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    built.app.stub.set_admin_mode(AdminMode::Ok);
    built.app.stub.clear_admin_calls();
    let unknown = "00000000-0000-4000-8000-00000000dead";
    for (method, route, status) in [
        (
            "POST",
            "/api/platform-admin/customers/{platform_admin_user_id}/block".to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "DELETE",
            "/api/platform-admin/customers/{platform_admin_user_id}".to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/platform-admin/customers/{second_admin_user_id}/block".to_string(),
            StatusCode::FORBIDDEN,
        ),
        (
            "DELETE",
            "/api/platform-admin/customers/{second_admin_user_id}".to_string(),
            StatusCode::FORBIDDEN,
        ),
        (
            "POST",
            format!("/api/platform-admin/customers/{unknown}/block"),
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("/api/platform-admin/customers/{unknown}/unblock"),
            StatusCode::NOT_FOUND,
        ),
        (
            "DELETE",
            format!("/api/platform-admin/customers/{unknown}"),
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            "/api/platform-admin/customers/{deleted_user_id}/block".to_string(),
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            "/api/platform-admin/customers/{deleted_user_id}/unblock".to_string(),
            StatusCode::NOT_FOUND,
        ),
        (
            "DELETE",
            "/api/platform-admin/customers/{deleted_user_id}".to_string(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let answer = call(&built, Some(Who::Admin), method, &route, None).await;
        assert_eq!(answer.status, status, "{method} {route}: {}", answer.text());
    }
    assert_eq!(
        keycloak_calls(&built),
        Vec::<String>::new(),
        "a refused action asks the identity provider nothing"
    );
}

/// Two deletes of one customer at once: the per-customer lock makes the second one see the
/// tombstone of the first, so it is the 404 and makes NO Keycloak call (without the lock both
/// would call Keycloak); the first one is the 204. The same with a failing Keycloak: both
/// answer 500 (one after the other) and the row is untouched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_deletes_of_one_customer_at_once_call_keycloak_once() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    built.app.stub.set_admin_mode(AdminMode::Ok);
    built.app.stub.clear_admin_calls();
    let answers = futures_util::future::join_all(
        (0..2).map(|_| call(&built, Some(Who::Admin), "DELETE", CUSTOMER, None)),
    )
    .await;
    let mut statuses: Vec<u16> = answers.iter().map(|a| a.status.as_u16()).collect();
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        vec![204, 404],
        "{:?}",
        answers.iter().map(|a| a.text()).collect::<Vec<_>>()
    );
    assert_eq!(
        keycloak_calls(&built),
        vec!["POST token".to_string(), "DELETE <user>".to_string()],
        "one token and one delete: the loser never reached Keycloak"
    );

    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    built.app.stub.set_admin_mode(AdminMode::UsersStatus(500));
    let answers = futures_util::future::join_all(
        (0..2).map(|_| call(&built, Some(Who::Admin), "DELETE", CUSTOMER, None)),
    )
    .await;
    for answer in &answers {
        assert_eq!(
            answer.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            answer.text()
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT (deleted_at IS NULL)::text FROM app_users WHERE id = '{outsider_user_id}'"
        )
        .await,
        "true"
    );
}

/// Plain tier: the per-customer lock excludes a second holder of the SAME customer, lets another
/// customer through, and leaves no entry behind once the holders are gone.
#[tokio::test]
async fn the_customer_action_lock_is_per_customer_and_cleans_up() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let held = super::lock_customer_action(a).await;
    // another customer is not held up
    let other = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        super::lock_customer_action(b),
    )
    .await
    .expect("a lock of another customer is free");
    // the same customer is
    let waiting = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        super::lock_customer_action(a),
    )
    .await;
    assert!(waiting.is_err(), "the same customer's lock is held");
    drop(held);
    let again = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        super::lock_customer_action(a),
    )
    .await
    .expect("free after the holder let go");
    drop(again);
    drop(other);
    let map = super::CUSTOMER_ACTION_LOCKS
        .get()
        .expect("initialised")
        .lock()
        .unwrap();
    assert!(
        !map.contains_key(&a) && !map.contains_key(&b),
        "no entry is left behind"
    );
}

/// `stream_admin_dashboard` is owned by the streaming suite (VEZHA-48): it is a
/// WebSocket upgrade, and its authentication (401 / 403) runs in the handler
/// body, after the `WebSocketUpgrade` extractor. The in-process router has no
/// socket, so no request can get past the extractor; this records what it
/// answers instead. (The 401 / 403 over a real socket are recorded in suite 5.)
#[tokio::test]
async fn the_dashboard_websocket_needs_an_upgrade_before_it_looks_at_any_token() {
    assert_clean_environment();
    let app = TestApp::in_memory().await;
    let token = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    let plain = app
        .fetch(
            TestRequest::new("GET", "/api/platform-admin/dashboard")
                .bearer(&token)
                .client_ip(&next_client_ip()),
        )
        .await;
    assert_eq!(
        (plain.status, plain.text().as_str()),
        (
            StatusCode::BAD_REQUEST,
            "Connection header did not include 'upgrade'"
        ),
        "an authenticated admin gets no snapshot over a plain request"
    );
    // With the handshake headers the in-process router (no socket, so no
    // upgrade state) still cannot upgrade; anonymous and admin get the same
    // answer, i.e. the 401 / 403 of the handler body is not reachable here.
    for token in [None, Some(token.as_str())] {
        let mut request = TestRequest::new("GET", "/api/platform-admin/dashboard")
            .client_ip(&next_client_ip())
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
        if let Some(token) = token {
            request = request.bearer(token);
        }
        let upgraded = app.fetch(request).await;
        assert_eq!(
            (upgraded.status, upgraded.text().as_str()),
            (
                StatusCode::UPGRADE_REQUIRED,
                "WebSocket request couldn't be upgraded since no upgrade state was present"
            ),
            "token present: {}",
            token.is_some()
        );
    }
}

// ---- VEZHA-90: clear-metrics answers like its sibling routes and leaves an audit row -------------
//
// Before: any text was a server id, the route always answered 204, the DELETE ran for ids that
// name no server and nothing was audited. Now: 401 / 403 first (unchanged), then `invalid uuid`
// (400, 0x00FF0006) and `server not found` (404, 0x0008003E; 0x0008003F without a database), both
// before any DELETE; a successful clear writes one `ServerMetricsClear` row under the server's
// cluster. The probes below prove "no DELETE" two ways: a sentinel row of the very id that was
// asked for survives, and a statement trigger on `metric_samples` raises on ANY DELETE, so a
// DELETE of zero rows would turn the 404 into a 500.

const CLEAR_METRICS_AUDIT_ROWS: &str =
    "SELECT count(*)::text FROM audit_log WHERE action = 'ServerMetricsClear'";

async fn metrics_probe(built: &crate::characterization::Built) -> tokio_postgres::Client {
    connect_postgres(
        built.app.metrics_db.as_ref().expect("Env::Metrics").url(),
        "vezha90-metrics-probe",
    )
    .await
    .expect("connect the metrics stand-in")
}

async fn sample_count(metrics: &tokio_postgres::Client, server_id: Option<&str>) -> i64 {
    let row = match server_id {
        Some(id) => {
            metrics
                .query_one(
                    "SELECT count(*) FROM metric_samples WHERE server_id = $1",
                    &[&id],
                )
                .await
        }
        None => {
            metrics
                .query_one("SELECT count(*) FROM metric_samples", &[])
                .await
        }
    };
    row.expect("count samples").get(0)
}

async fn plant_sentinel(metrics: &tokio_postgres::Client, server_id: &str) {
    metrics
        .execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value) \
             VALUES ($1, 'cpu.total', 1)",
            &[&server_id],
        )
        .await
        .expect("plant a sentinel sample");
}

/// Any DELETE on `metric_samples` (even one that matches no row) raises.
async fn plant_delete_trap(metrics: &tokio_postgres::Client) {
    metrics
        .batch_execute(
            "CREATE FUNCTION vezha90_no_delete() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'no DELETE may reach metric_samples'; END $f$; \
             CREATE TRIGGER vezha90_no_delete BEFORE DELETE ON metric_samples \
             FOR EACH STATEMENT EXECUTE FUNCTION vezha90_no_delete();",
        )
        .await
        .expect("plant the DELETE trap");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_of_a_malformed_id_is_a_400_and_deletes_nothing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let metrics = metrics_probe(&built).await;
    let malformed = [
        "not-a-uuid",
        "web-01",
        "1234",
        "0000000000000000000000000000000g",
        "00000000-0000-0000-0000-00000000000",
    ];
    for id in malformed {
        plant_sentinel(&metrics, id).await;
    }
    plant_delete_trap(&metrics).await;
    let total_before = sample_count(&metrics, None).await;
    for id in malformed {
        let path = format!("/api/platform-admin/servers/{id}/clear-metrics");
        let refused = call(&built, Some(Who::Admin), "POST", &path, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::BAD_REQUEST, Some("0x00FF0006")),
            "{id}: {}",
            refused.text()
        );
        assert_eq!(refused.json()["error"], "invalid uuid", "{id}");
        assert_eq!(sample_count(&metrics, Some(id)).await, 1, "{id}: sentinel");
    }
    assert_eq!(sample_count(&metrics, None).await, total_before);
    assert_eq!(
        scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await,
        "0",
        "a refused id is not audited"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_of_an_unknown_server_is_a_404_and_issues_no_delete() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let metrics = metrics_probe(&built).await;
    let unknown = Uuid::new_v4().to_string();
    plant_sentinel(&metrics, &unknown).await;
    plant_delete_trap(&metrics).await;
    let total_before = sample_count(&metrics, None).await;
    let path = format!("/api/platform-admin/servers/{unknown}/clear-metrics");
    let refused = call(&built, Some(Who::Admin), "POST", &path, None).await;
    assert_eq!(
        (refused.status, code_of(&refused).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x0008003E")),
        "{}",
        refused.text()
    );
    assert_eq!(refused.json()["error"], "server not found");
    assert_eq!(
        sample_count(&metrics, Some(&unknown)).await,
        1,
        "only an existing server's metrics are cleared: the sentinel of the unknown id survives"
    );
    assert_eq!(sample_count(&metrics, None).await, total_before);
    assert_eq!(scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clearing_an_existing_server_returns_204_clears_only_it_and_writes_one_audit_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let web = fixture.id("server_id").to_string();
    let other = fixture.id("db_server_id").to_string();
    let admin = fixture.id("platform_admin_user_id").to_string();
    let metrics = metrics_probe(&built).await;
    plant_sentinel(&metrics, &other).await;
    assert_eq!(sample_count(&metrics, Some(&web)).await, 2);
    let audit_total_before = scalar(&built, "SELECT count(*)::text FROM audit_log").await;

    let ip = next_client_ip();
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::Admin, built.fixture.as_ref()));
    let request = TestRequest::new(
        "POST",
        &format!("/api/platform-admin/servers/{web}/clear-metrics"),
    )
    .client_ip(&ip)
    .bearer(&token);
    let cleared = built.app.fetch(request).await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.text());
    assert!(cleared.body.is_empty());
    assert_eq!(sample_count(&metrics, Some(&web)).await, 0);
    assert_eq!(
        sample_count(&metrics, Some(&other)).await,
        1,
        "another server's samples are not touched"
    );

    assert_eq!(scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await, "1");
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        (audit_total_before.parse::<i64>().unwrap() + 1).to_string(),
        "exactly one row was added"
    );
    let row = scalar(
        &built,
        "SELECT concat_ws('|', actor_id, actor_type, resource_type, resource_id, metadata::text, ip, \
                (cluster_id = (SELECT cluster_id FROM servers WHERE id = '{server_id}'))::text) \
         FROM audit_log WHERE action = 'ServerMetricsClear'",
    )
    .await;
    assert_eq!(
        row,
        format!("{admin}|User|Server|{web}|{{}}|{ip}|true"),
        "actor, target server, caller address and the server's cluster; no metrics data"
    );

    // The id is canonicalised: the upper-case spelling clears the same samples, and a second
    // clear is still a 204 with its own row.
    plant_sentinel(&metrics, &web).await;
    let upper = call(
        &built,
        Some(Who::Admin),
        "POST",
        &format!(
            "/api/platform-admin/servers/{}/clear-metrics",
            web.to_uppercase()
        ),
        None,
    )
    .await;
    assert_eq!(upper.status, StatusCode::NO_CONTENT, "{}", upper.text());
    assert_eq!(sample_count(&metrics, Some(&web)).await, 0);
    assert_eq!(scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await, "2");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_authorisation_comes_before_the_id_check_and_answers_the_same_bytes() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let metrics = metrics_probe(&built).await;
    plant_delete_trap(&metrics).await;
    let total_before = sample_count(&metrics, None).await;
    let unknown = Uuid::new_v4().to_string();
    for who in [
        None,
        Some(Who::Owner),
        Some(Who::Viewer),
        Some(Who::Outsider),
    ] {
        let mut answers = Vec::new();
        for id in ["{server_id}", "not-a-uuid", unknown.as_str()] {
            let path = format!("/api/platform-admin/servers/{id}/clear-metrics");
            let denied = call(&built, who, "POST", &path, None).await;
            assert!(
                matches!(
                    denied.status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ),
                "{who:?} {id}: {} {}",
                denied.status,
                denied.text()
            );
            answers.push((denied.status, denied.body.clone()));
        }
        assert!(
            answers.windows(2).all(|pair| pair[0] == pair[1]),
            "{who:?}: the refusal is the same bytes whatever the id is"
        );
    }
    assert_eq!(sample_count(&metrics, None).await, total_before);
    assert_eq!(scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_write_does_not_fail_the_clear_and_is_counted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let web = fixture.id("server_id").to_string();
    let business = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha90-audit-fault")
        .await
        .expect("connect");
    business
        .batch_execute(
            "CREATE FUNCTION vezha90_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
             CREATE TRIGGER vezha90_fail_audit BEFORE INSERT ON audit_log \
             FOR EACH ROW EXECUTE FUNCTION vezha90_fail_audit();",
        )
        .await
        .expect("plant the failing audit table");
    let metrics = metrics_probe(&built).await;
    let before = crate::metrics::audit_write_failures().get();
    let cleared = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/servers/{server_id}/clear-metrics",
        None,
    )
    .await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.text());
    assert_eq!(
        sample_count(&metrics, Some(&web)).await,
        0,
        "the clear is not undone by the failed row"
    );
    assert!(
        crate::metrics::audit_write_failures().get() > before,
        "the failed row is counted"
    );
    assert_eq!(scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_without_a_business_database_checks_the_id_and_the_store() {
    assert_clean_environment();
    let metrics_db = TestDb::create_empty()
        .await
        .expect("create the metrics stand-in database");
    let probe = connect_postgres(metrics_db.url(), "vezha90-memory-metrics")
        .await
        .expect("connect the metrics stand-in");
    probe
        .batch_execute(
            "CREATE TABLE metric_samples (
                 server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                 metric_value DOUBLE PRECISION NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                 labels_json TEXT NOT NULL DEFAULT '')",
        )
        .await
        .expect("create the stand-in table");
    let unknown = Uuid::new_v4().to_string();
    plant_sentinel(&probe, &unknown).await;
    plant_sentinel(&probe, "not-a-uuid").await;
    plant_delete_trap(&probe).await;
    let app = TestApp::builder()
        .metrics_database(metrics_db)
        .build()
        .await;
    let token = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    for (id, status, code) in [
        ("not-a-uuid", StatusCode::BAD_REQUEST, "0x00FF0006"),
        (unknown.as_str(), StatusCode::NOT_FOUND, "0x0008003F"),
    ] {
        let response = app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!("/api/platform-admin/servers/{id}/clear-metrics"),
                )
                .bearer(&token)
                .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(
            (response.status, response.json()["code"].as_str()),
            (status, Some(code)),
            "{id}: {}",
            response.text()
        );
    }
    assert_eq!(sample_count(&probe, None).await, 2, "nothing was deleted");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_takes_every_uuid_spelling_and_deletes_and_audits_the_canonical_id() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let web = fixture.id("server_id");
    let canonical = web.to_string();
    let metrics = metrics_probe(&built).await;
    // `Uuid::parse_str` takes the simple, braced, urn and upper-case spellings; the samples are
    // keyed by the lower-case hyphenated text, so the DELETE must bind the parsed id, not the text.
    let spellings = [
        web.simple().to_string(),
        web.simple().to_string().to_uppercase(),
        format!("%7B{canonical}%7D"),
        format!("urn:uuid:{canonical}"),
        canonical.to_uppercase(),
    ];
    for (number, spelling) in spellings.iter().enumerate() {
        plant_sentinel(&metrics, &canonical).await;
        assert!(
            sample_count(&metrics, Some(&canonical)).await >= 1,
            "{spelling}: planted"
        );
        let path = format!("/api/platform-admin/servers/{spelling}/clear-metrics");
        let cleared = call(&built, Some(Who::Admin), "POST", &path, None).await;
        assert_eq!(
            cleared.status,
            StatusCode::NO_CONTENT,
            "{spelling}: {}",
            cleared.text()
        );
        assert_eq!(
            sample_count(&metrics, Some(&canonical)).await,
            0,
            "{spelling}: the canonical id's samples are gone"
        );
        assert_eq!(
            scalar(&built, CLEAR_METRICS_AUDIT_ROWS).await,
            (number + 1).to_string(),
            "{spelling}: one audit row per clear"
        );
    }
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log WHERE action = 'ServerMetricsClear' \
                 AND resource_id = '{canonical}'"
            ),
        )
        .await,
        spellings.len().to_string(),
        "every row names the canonical server id"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_clear_by_a_platform_admin_outside_the_cluster_shows_in_the_clusters_audit_list() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Metrics, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a database app");
    let web = fixture.id("server_id").to_string();
    let cluster = fixture.id("cluster_id").to_string();
    // The platform admin is neither the owner nor a member of the server's cluster (sibling
    // routes let a platform admin act on any server): the clear still works and is recorded
    // under the server's cluster, where that cluster's owner reads it.
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM clusters WHERE id = '{cluster_id}' \
             AND owner_id = '{platform_admin_user_id}'"
        )
        .await,
        "0"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM cluster_members WHERE cluster_id = '{cluster_id}' \
             AND user_id = '{platform_admin_user_id}'"
        )
        .await,
        "0"
    );
    let cleared = call(
        &built,
        Some(Who::Admin),
        "POST",
        "/api/platform-admin/servers/{server_id}/clear-metrics",
        None,
    )
    .await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.text());

    let listed = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit",
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let body = listed.json();
    let rows: Vec<&serde_json::Value> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|row| row["action"] == "ServerMetricsClear")
        .collect();
    assert_eq!(rows.len(), 1, "{}", listed.text());
    let admin_email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{platform_admin_user_id}'",
    )
    .await;
    let row = rows[0];
    assert_eq!(
        row["actorId"],
        admin_email.as_str(),
        "the actor is the admin"
    );
    assert_eq!(row["actorType"], "User");
    assert_eq!(row["resourceType"], "Server");
    assert_eq!(row["resourceId"], web.as_str());
    assert_eq!(row["metadata"], serde_json::json!({}), "no metrics data");
    assert_eq!(row["ip"].as_str().map(str::is_empty), Some(false));
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log WHERE action = 'ServerMetricsClear' \
                 AND cluster_id = '{cluster}'"
            ),
        )
        .await,
        "1"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn clear_metrics_without_a_business_database_clears_a_store_server_and_only_it() {
    assert_clean_environment();
    let metrics_db = TestDb::create_empty()
        .await
        .expect("create the metrics stand-in database");
    let probe = connect_postgres(metrics_db.url(), "vezha90-memory-success")
        .await
        .expect("connect the metrics stand-in");
    probe
        .batch_execute(
            "CREATE TABLE metric_samples (
                 server_id TEXT NOT NULL, metric_key TEXT NOT NULL,
                 metric_value DOUBLE PRECISION NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                 labels_json TEXT NOT NULL DEFAULT '')",
        )
        .await
        .expect("create the stand-in table");
    let app = TestApp::builder()
        .metrics_database(metrics_db)
        .build()
        .await;
    let known = Uuid::new_v4();
    let other = Uuid::new_v4().to_string();
    {
        let mut store = app.state.store.write().await;
        store.servers.insert(
            known,
            crate::Server {
                id: known,
                cluster_id: Uuid::new_v4(),
                name: "store-web".into(),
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
    let canonical = known.to_string();
    plant_sentinel(&probe, &other).await;
    let token = app.stub.mint(&TokenSpec::user("admin@vezha.test").admin());
    for spelling in [canonical.clone(), canonical.to_uppercase()] {
        plant_sentinel(&probe, &canonical).await;
        plant_sentinel(&probe, &canonical).await;
        let cleared = app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!("/api/platform-admin/servers/{spelling}/clear-metrics"),
                )
                .bearer(&token)
                .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(
            cleared.status,
            StatusCode::NO_CONTENT,
            "{spelling}: {}",
            cleared.text()
        );
        assert!(cleared.body.is_empty(), "{spelling}");
        assert_eq!(
            sample_count(&probe, Some(&canonical)).await,
            0,
            "{spelling}: the store server's samples are gone"
        );
        assert_eq!(
            sample_count(&probe, Some(&other)).await,
            1,
            "{spelling}: another id's samples stay"
        );
    }
}

// ---- VEZHA-98: cancelling a cancelled licence keeps the first cancellation ----

const SPARE_LICENSE_CANCEL: &str = "/api/platform-admin/licenses/{spare_license_id}/cancel";
const CANCELLED_LICENSE_CANCEL: &str = "/api/platform-admin/licenses/{cancelled_license_id}/cancel";
const UNKNOWN_LICENSE_CANCEL: &str =
    "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/cancel";
const ALREADY_CANCELLED_BODY: &str = r#"{"code":"0x00080009","error":"license already cancelled"}"#;
const NOT_FOUND_BODY: &str = r#"{"code":"0x00080008","error":"license not found"}"#;
/// The time the lock-held test gives the "first" cancellation, as `cancellation_of` prints it:
/// old and fixed, so that no clock has to be controlled and an overwrite with now() cannot be
/// mistaken for it.
const FIRST_CANCEL: &str = "2025-01-01 00:00:00.000000";

fn cancel_body(reason: &str) -> String {
    format!(r#"{{"reason":"{reason}","comment":"comment of {reason}"}}"#)
}

/// `cancelled_at | cancel_reason | cancel_comment | is_active` of one licence, as text (the time
/// in UTC with its microseconds, so a rewrite by a later statement cannot hide).
async fn cancellation_of(built: &Built, licence: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT coalesce(to_char(cancelled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US'), '-') \
             || ' | ' || coalesce(cancel_reason, '-') || ' | ' || coalesce(cancel_comment, '-') \
             || ' | ' || is_active::text FROM licenses WHERE id = '{{{licence}}}'"
        ),
    )
    .await
}

/// Assignments of one licence that are still active (`deactivated_at IS NULL`).
async fn active_assignments_of(built: &Built, licence: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id = '{{{licence}}}' AND deactivated_at IS NULL"
        ),
    )
    .await
}

async fn audit_rows(built: &Built) -> String {
    scalar(built, "SELECT count(*)::text FROM audit_log").await
}

/// A second cancel, and a third, answer the 409 of today and write nothing: the first reason,
/// comment and time stay, no assignment is touched again, no audit row appears. The first cancel
/// answers 200 with the licence as cancelled.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_repeated_cancel_keeps_the_first_reason_and_time_and_answers_409() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let audit_before = audit_rows(&built).await;
    assert!(
        cancellation_of(&built, "license_id")
            .await
            .starts_with("- | - | - | true"),
        "the fixture licence was never cancelled"
    );

    let first = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(&cancel_body("first")),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let json = first.json();
    assert_eq!(json["cancelReason"], "first");
    assert_eq!(json["cancelComment"], "comment of first");
    assert_eq!(json["isActive"], false);
    assert!(json["cancelledAt"].is_string(), "{json}");
    let kept = cancellation_of(&built, "license_id").await;
    assert!(
        kept.ends_with(" | first | comment of first | false"),
        "{kept}"
    );
    assert_eq!(active_assignments_of(&built, "license_id").await, "0");

    for round in 1..=3 {
        let again = call(
            &built,
            Some(Who::Admin),
            "PUT",
            LICENSE_CANCEL,
            Some(&cancel_body(&format!("later {round}"))),
        )
        .await;
        assert_eq!(
            again.status,
            StatusCode::CONFLICT,
            "round {round}: {}",
            again.text()
        );
        assert_eq!(again.text(), ALREADY_CANCELLED_BODY, "round {round}");
        assert_eq!(
            cancellation_of(&built, "license_id").await,
            kept,
            "round {round}: time, reason and comment are the first ones"
        );
    }
    // the assignment the first cancel deactivated keeps its date: nothing deactivates again
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id = '{license_id}' AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "1"
    );
    // today's code writes no audit row on a cancel, first or repeated
    assert_eq!(audit_rows(&built).await, audit_before, "no audit row");
}

/// Four cancels of one licence at once, each with its own reason: exactly one of them is the
/// cancel (200), the other three are the 409, and the stored reason, comment and the answer of the
/// 200 are the winner's. Run on a licence with an active assignment and on one with a pending one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn four_concurrent_cancels_leave_one_reason_the_winners() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    for (licence, path) in [
        ("license_id", LICENSE_CANCEL),
        ("spare_license_id", SPARE_LICENSE_CANCEL),
    ] {
        let bodies: Vec<String> = (0..4)
            .map(|n| cancel_body(&format!("{licence}-{n}")))
            .collect();
        let answers = futures_util::future::join_all(
            bodies
                .iter()
                .map(|body| call(&built, Some(Who::Admin), "PUT", path, Some(body))),
        )
        .await;
        let winners: Vec<usize> = answers
            .iter()
            .enumerate()
            .filter(|(_, a)| a.status == StatusCode::OK)
            .map(|(n, _)| n)
            .collect();
        assert_eq!(winners.len(), 1, "{licence}: exactly one cancel wins");
        for (n, answer) in answers.iter().enumerate() {
            if n != winners[0] {
                assert_eq!(answer.status, StatusCode::CONFLICT, "{licence} #{n}");
                assert_eq!(answer.text(), ALREADY_CANCELLED_BODY, "{licence} #{n}");
            }
        }
        let winner = format!("{licence}-{}", winners[0]);
        assert_eq!(answers[winners[0]].json()["cancelReason"], winner.as_str());
        let stored = cancellation_of(&built, licence).await;
        assert!(
            stored.ends_with(&format!(" | {winner} | comment of {winner} | false")),
            "{licence}: the stored cancellation is the winner's: {stored}"
        );
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM licenses WHERE cancel_reason LIKE '{licence}-%'"
                )
            )
            .await,
            "1",
            "{licence}: one reason only"
        );
        assert_eq!(active_assignments_of(&built, licence).await, "0");
    }
}

/// The race itself, without luck: a cancel's UPDATE is held at the licence row's lock while
/// another session writes a cancellation (the first one) and commits. The held statement must
/// then match nothing, answer the 409 and leave the first time and reason alone, and, since it
/// cancelled nothing, must not deactivate the assignments either. A cancel that read first and
/// wrote after, or one that writes unconditionally, overwrites the rival's cancellation.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cancel_held_at_the_row_lock_keeps_the_cancellation_a_competing_cancel_committed_meanwhile()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let licence = built.fixture.as_ref().unwrap().id("license_id");
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-rival").await.unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher").await.unwrap();

    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM licenses WHERE id = '{licence}' FOR UPDATE;"
        ))
        .await
        .unwrap();

    let latecomer = cancel_body("latecomer");
    let cancel = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(&latecomer),
    );
    let rival_commits = async {
        // wait (bounded, generously) until the handler's UPDATE is queued behind the lock
        let waited =
            wait_for_a_queued_statement(&watcher, "UPDATE licenses SET cancelled_at").await;
        // always release the lock, so that a failed wait cannot hang the cancel
        rival
            .batch_execute(&format!(
                "UPDATE licenses SET cancelled_at = TIMESTAMPTZ '{FIRST_CANCEL}+00', \
                     cancel_reason = 'the rival', cancel_comment = 'comment of the rival', \
                     is_active = false WHERE id = '{licence}'; COMMIT;"
            ))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the cancel's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(cancel, rival_commits);
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.text());
    assert_eq!(answer.text(), ALREADY_CANCELLED_BODY);
    assert_eq!(
        cancellation_of(&built, "license_id").await,
        format!("{FIRST_CANCEL} | the rival | comment of the rival | false"),
        "the cancel that waited kept what the other cancel committed"
    );
    assert_eq!(
        active_assignments_of(&built, "license_id").await,
        "1",
        "the cancel that lost deactivated nothing"
    );
}

/// Unchanged by the guard: an unknown id and a deleted licence are the 404 and write nothing; a
/// never-cancelled licence is cancelled as before (the reason defaults, the comment stays null,
/// its assignment is deactivated today, other licences are untouched).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn cancel_of_an_unknown_id_and_of_a_never_cancelled_licence_answer_as_before() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let audit_before = audit_rows(&built).await;
    let cancelled_count = "SELECT count(*)::text FROM licenses WHERE cancelled_at IS NOT NULL";
    assert_eq!(
        scalar(&built, cancelled_count).await,
        "1",
        "only the fixture's cancelled licence"
    );

    for (what, path) in [
        ("unknown id", UNKNOWN_LICENSE_CANCEL),
        (
            "deleted licence",
            "/api/platform-admin/licenses/{deleted_license_id}/cancel",
        ),
    ] {
        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            path,
            Some(&cancel_body("nobody")),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{what}: {}",
            answer.text()
        );
        assert_eq!(answer.text(), NOT_FOUND_BODY, "{what}");
    }
    assert_eq!(scalar(&built, cancelled_count).await, "1");
    assert_eq!(
        cancellation_of(&built, "deleted_license_id").await,
        "- | - | - | true",
        "a deleted licence is not cancelled by a 404"
    );

    let answer = call(
        &built,
        Some(Who::Admin),
        "PUT",
        SPARE_LICENSE_CANCEL,
        Some("{}"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let json = answer.json();
    assert_eq!(json["cancelReason"], "Cancelled by admin");
    assert!(json["cancelComment"].is_null(), "{json}");
    assert_eq!(json["isActive"], false);
    assert!(json["cancelledAt"].is_string(), "{json}");
    assert!(
        cancellation_of(&built, "spare_license_id")
            .await
            .ends_with(" | Cancelled by admin | - | false"),
        "stored with the default reason and no comment"
    );
    assert_eq!(active_assignments_of(&built, "spare_license_id").await, "0");
    assert_eq!(
        scalar(&built, cancelled_count).await,
        "2",
        "the fixture's cancelled licence and this one, no other"
    );
    assert_eq!(audit_rows(&built).await, audit_before, "no audit row");
}

/// VEZHA-162: the licence the resolver reads for a server. A cancelled licence does not
/// license: web-01's Total licence stops licensing with the cancel and stays gone after a
/// repeated and after four concurrent cancels; db-01 holds an assignment of the fixture's
/// cancelled licence, which never licensed and still does not after a refused re-cancel.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_resolver_still_treats_a_cancelled_licence_as_not_licensing() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (web, db_server) = (fixture.id("server_id"), fixture.id("db_server_id"));
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "admin-suite-resolver")
        .await
        .unwrap();
    let licence_of = |server: Uuid| {
        let probe = &probe;
        async move {
            crate::grpc_modes::load_licence_of_server(probe, server)
                .await
                .expect("load the licence of the server")
                .licence
        }
    };

    let held = licence_of(web).await.expect("web-01 holds a Total licence");
    assert_eq!(held.level, crate::licence_resolver::Level::Total);
    assert!(
        licence_of(db_server).await.is_none(),
        "db-01: cancelled licence"
    );

    let first = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(CANCEL_BODY),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert!(
        licence_of(web).await.is_none(),
        "cancelled: web-01 is not licensed"
    );

    let again = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(CANCEL_BODY),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text());
    let refused = call(
        &built,
        Some(Who::Admin),
        "PUT",
        CANCELLED_LICENSE_CANCEL,
        Some(CANCEL_BODY),
    )
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text());
    let four = futures_util::future::join_all((0..4).map(|_| {
        call(
            &built,
            Some(Who::Admin),
            "PUT",
            LICENSE_CANCEL,
            Some(CANCEL_BODY),
        )
    }))
    .await;
    assert!(four.iter().all(|a| a.status == StatusCode::CONFLICT));
    assert!(licence_of(web).await.is_none(), "still not licensed");
    assert!(
        licence_of(db_server).await.is_none(),
        "db-01 still not licensed"
    );
}

// ---- VEZHA-98 QA: a cancel that races a delete, and a licence that is cancelled AND deleted ----

/// The other half of the race: a cancel's UPDATE is held at the licence row's lock while another
/// session SOFT-DELETES the licence and commits. The held statement re-evaluates its WHERE against
/// the committed row, finds the licence deleted, writes nothing, and the follow-up lookup answers
/// the 404 of a deleted licence (not a 200 that cancels a deleted licence, not a 409, not a 500).
/// The licence stays uncancelled and its assignment active: a cancel that lost does not deactivate.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cancel_held_at_the_row_lock_while_the_licence_is_deleted_answers_404_and_writes_nothing()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let licence = built.fixture.as_ref().unwrap().id("license_id");
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-deleter").await.unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher").await.unwrap();

    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM licenses WHERE id = '{licence}' FOR UPDATE;"
        ))
        .await
        .unwrap();

    let latecomer = cancel_body("latecomer");
    let cancel = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(&latecomer),
    );
    let rival_deletes = async {
        let waited =
            wait_for_a_queued_statement(&watcher, "UPDATE licenses SET cancelled_at").await;
        // always release the lock, so that a failed wait cannot hang the cancel
        rival
            .batch_execute(&format!(
                "UPDATE licenses SET deleted_at = NOW() WHERE id = '{licence}'; COMMIT;"
            ))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the cancel's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(cancel, rival_deletes);
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.text());
    assert_eq!(answer.text(), NOT_FOUND_BODY);
    assert_eq!(
        cancellation_of(&built, "license_id").await,
        "- | - | - | true",
        "the licence the other session deleted was not cancelled"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (deleted_at IS NOT NULL)::text FROM licenses WHERE id = '{license_id}'"
        )
        .await,
        "true"
    );
    assert_eq!(
        active_assignments_of(&built, "license_id").await,
        "1",
        "the cancel that found the licence deleted deactivated nothing"
    );
}

/// A licence that was cancelled and then deleted is, for a cancel, a deleted licence: the 404 of
/// the base (its lookup filtered `deleted_at IS NULL` first), never the 409 of a cancelled one.
/// The cancellation it carries is left as it was.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn cancel_of_a_licence_that_is_cancelled_and_then_deleted_answers_404_not_409() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let first = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(&cancel_body("first")),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let deleted = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let kept = cancellation_of(&built, "license_id").await;
    assert!(
        kept.ends_with(" | first | comment of first | false"),
        "{kept}"
    );

    let again = call(
        &built,
        Some(Who::Admin),
        "PUT",
        LICENSE_CANCEL,
        Some(&cancel_body("after the delete")),
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.text());
    assert_eq!(again.text(), NOT_FOUND_BODY);
    assert_eq!(cancellation_of(&built, "license_id").await, kept);
}

/// A NUL byte in the reason or the comment makes Postgres refuse the cancel's UPDATE before its
/// WHERE is looked at. The code before VEZHA-98 read the licence first, so it answered the 404 for
/// an unknown or a deleted licence and the 409 for a cancelled one whatever the text; a licence
/// still to be cancelled answered the 500 of the failed write (pinned here as today's behaviour,
/// not endorsed) and stayed uncancelled. The conditional UPDATE alone would answer 500 to all of
/// them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_nul_byte_in_the_reason_or_comment_keeps_the_404_and_409_of_the_lookup_before_the_write()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let nul_bodies = [r#"{"reason":"a\u0000b"}"#, r#"{"comment":"a\u0000b"}"#];
    for body in nul_bodies {
        for (what, path, status, expected) in [
            (
                "unknown id",
                UNKNOWN_LICENSE_CANCEL,
                StatusCode::NOT_FOUND,
                NOT_FOUND_BODY,
            ),
            (
                "deleted licence",
                "/api/platform-admin/licenses/{deleted_license_id}/cancel",
                StatusCode::NOT_FOUND,
                NOT_FOUND_BODY,
            ),
            (
                "cancelled licence",
                CANCELLED_LICENSE_CANCEL,
                StatusCode::CONFLICT,
                ALREADY_CANCELLED_BODY,
            ),
            (
                "active licence",
                LICENSE_CANCEL,
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"code":"0x00FF0002","error":"failed to cancel license"}"#,
            ),
        ] {
            let answer = call(&built, Some(Who::Admin), "PUT", path, Some(body)).await;
            assert_eq!(answer.status, status, "{what} / {body}: {}", answer.text());
            assert_eq!(answer.text(), expected, "{what} / {body}");
        }
    }
    assert_eq!(
        cancellation_of(&built, "license_id").await,
        "- | - | - | true",
        "the refused write left the active licence uncancelled"
    );
    assert_eq!(active_assignments_of(&built, "license_id").await, "1");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM licenses WHERE cancelled_at IS NOT NULL"
        )
        .await,
        "1",
        "only the fixture's cancelled licence"
    );
}

/// VEZHA-93: the server row of the admin cluster list carries the server's `last_seen_at` (it was
/// hard-coded `null`). Plain tier: the mapping alone; the value is written by the agent stream
/// since VEZHA-173, so a connected agent's server shows when it was last heard.
#[test]
fn the_admin_server_summary_carries_last_seen_at_when_the_server_has_one() {
    let at = crate::datetime::from_unix(1_700_000_000, 0).expect("a valid instant");
    let server = |last_seen_at| crate::Server {
        id: Uuid::nil(),
        cluster_id: Uuid::nil(),
        name: "web-01".to_string(),
        hostname: None,
        os: None,
        pinned_ip: None,
        platform_paused: false,
        ingest_mode: "Active".to_string(),
        alias: None,
        ip_stick_mode: true,
        created_at: at,
        agent_version: None,
        arch: None,
        last_ip: None,
        last_seen_at,
        has_gui: None,
    };
    let seen = crate::admin_server_summary_to_response(&server(Some(at)));
    assert_eq!(
        seen.last_seen_at.as_deref(),
        Some("2023-11-14T22:13:20+00:00"),
        "a server that was heard shows when"
    );
    let never = crate::admin_server_summary_to_response(&server(None));
    assert_eq!(never.last_seen_at, None, "a server never heard stays null");
}

// ---- VEZHA-85: issue-license validates first, deactivates the current assignment, is one statement ----

const ISSUE_DB_SERVER: &str = "/api/platform-admin/servers/{db_server_id}/issue-license";
const INVALID_LEVEL_BODY: &str = r#"{"code":"0x00080040","error":"invalid license level"}"#;
const END_BEFORE_START_BODY: &str =
    r#"{"code":"0x00080041","error":"end_date must not be before start_date"}"#;

fn issue_body(level: &str, start: &str, end: &str) -> String {
    format!(r#"{{"level":"{level}","startDate":"{start}","endDate":"{end}"}}"#)
}

async fn issue(
    built: &Built,
    path: &str,
    level: &str,
    start: &str,
    end: &str,
) -> super::http_harness::HttpResponse {
    call(
        built,
        Some(Who::Admin),
        "POST",
        path,
        Some(&issue_body(level, start, end)),
    )
    .await
}

/// What a refused issue must leave alone, as one text: the licence rows, the assignments with
/// their active flags, the ingest mode of db-01 (it starts at 'Ignore': a write that got through
/// would have set it 'Active') and the audit rows.
async fn issue_state(built: &Built) -> String {
    scalar(
        built,
        "SELECT (SELECT count(*) FROM licenses)::text \
         || ' | ' || (SELECT count(*) FROM server_license_assignments)::text \
         || ' | active ' || (SELECT count(*) FROM server_license_assignments \
                             WHERE deactivated_at IS NULL)::text \
         || ' | deactivated today ' || (SELECT count(*) FROM server_license_assignments \
                             WHERE deactivated_at = CURRENT_DATE)::text \
         || ' | ' || (SELECT ingest_mode FROM servers WHERE id = '{db_server_id}') \
         || ' | audit ' || (SELECT count(*) FROM audit_log)::text",
    )
    .await
}

/// Active (`deactivated_at IS NULL`) assignments of one fixture server.
async fn active_of(built: &Built, server: &str) -> String {
    scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{{{server}}}' AND deactivated_at IS NULL"
        ),
    )
    .await
}

/// An unknown level is the 400 `0x00080040` and nothing is written: not the licence, not an
/// assignment, no deactivation of the current one, not the ingest mode. The levels are exactly
/// the ones the create route accepts (`Total`, `Level360`, `Level720`, `Free`): the entitlement
/// spellings `360` / `720`, other cases, blanks and the empty text are refused like any other.
/// The level is judged before the dates, and an unknown server is still the 404 first.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unknown_level_is_refused_and_nothing_is_written() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = issue_state(&built).await;
    for level in [
        "Platinum", "360", "720", "total", "TOTAL", "level360", " Total", "Total ", "", "Total\\n",
    ] {
        for path in [ISSUE_LICENSE, ISSUE_DB_SERVER] {
            let refused = issue(&built, path, level, "2020-01-01", "2120-01-01").await;
            assert_eq!(
                refused.status,
                StatusCode::BAD_REQUEST,
                "{level:?}: {}",
                refused.text()
            );
            assert_eq!(refused.text(), INVALID_LEVEL_BODY, "{level:?}");
            assert_eq!(
                issue_state(&built).await,
                before,
                "{level:?}: nothing was written"
            );
        }
    }
    // the level is judged before the dates (the create route does the same)
    let both = issue(&built, ISSUE_LICENSE, "Platinum", "soon", "later").await;
    assert_eq!(both.text(), INVALID_LEVEL_BODY);
    // an unknown server stays the 404 whatever the body says
    let unknown = issue(
        &built,
        "/api/platform-admin/servers/00000000-0000-4000-8000-00000000dead/issue-license",
        "Platinum",
        "2020-01-01",
        "2120-01-01",
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.text());
    assert_eq!(issue_state(&built).await, before);
}

/// An end before the start is the 400 `0x00080041` and nothing is written, down to one day
/// (inside a month, across a month and across a year). The same day is still accepted as a
/// 0-month licence, as the create route's 0 months is. The badly formed dates keep their own
/// answers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_end_before_the_start_is_refused_and_nothing_is_written() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = issue_state(&built).await;
    for (start, end) in [
        ("2021-01-01", "2020-01-01"),
        ("2026-05-02", "2026-05-01"),
        ("2026-05-01", "2026-04-30"),
        ("2026-01-01", "2025-12-31"),
        ("2099-12-31", "2020-01-01"),
    ] {
        for path in [ISSUE_LICENSE, ISSUE_DB_SERVER] {
            let refused = issue(&built, path, "Total", start, end).await;
            assert_eq!(
                refused.status,
                StatusCode::BAD_REQUEST,
                "{start}..{end}: {}",
                refused.text()
            );
            assert_eq!(refused.text(), END_BEFORE_START_BODY, "{start}..{end}");
            assert_eq!(
                issue_state(&built).await,
                before,
                "{start}..{end}: nothing was written"
            );
        }
    }
    for (start, end, code) in [
        ("01/01/2020", "2021-01-01", "0x00080035"),
        ("2020-01-01", "soon", "0x00080036"),
    ] {
        let bad = issue(&built, ISSUE_LICENSE, "Total", start, end).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert_eq!(code_of(&bad).as_deref(), Some(code), "{start}..{end}");
    }
    assert_eq!(issue_state(&built).await, before);

    // the boundary: the same day, the day after, a month after
    for (end, months) in [("2026-05-01", 0), ("2026-05-02", 0), ("2026-06-01", 1)] {
        let ok = issue(&built, ISSUE_LICENSE, "Total", "2026-05-01", end).await;
        assert_eq!(ok.status, StatusCode::CREATED, "{end}: {}", ok.text());
        assert_eq!(ok.json()["durationMonths"], months, "{end}");
        assert_eq!(ok.json()["endDate"], end);
    }
}

/// Every level of the create route's set still issues: 201, the level stored as sent, the
/// licence belongs to the cluster owner and is created by the admin, ingestion is activated, and
/// the assignment is the server's only active one.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_valid_level_still_issues() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let owner = built
        .fixture
        .as_ref()
        .unwrap()
        .id("owner_user_id")
        .to_string();
    let admin = built
        .fixture
        .as_ref()
        .unwrap()
        .id("platform_admin_user_id")
        .to_string();
    for level in ["Total", "Level360", "Level720", "Free"] {
        let ok = issue(&built, ISSUE_DB_SERVER, level, "2020-01-01", "2120-01-01").await;
        assert_eq!(ok.status, StatusCode::CREATED, "{level}: {}", ok.text());
        let json = ok.json();
        assert_eq!(json["level"], level);
        assert_eq!(json["customerId"], owner.as_str());
        assert_eq!(json["createdByUserId"], admin.as_str());
        assert_eq!(json["durationMonths"], 1200);
        assert_eq!(json["isActive"], true, "{level}");
        let id = json["id"].as_str().unwrap().to_string();
        assert_eq!(
            scalar(
                &built,
                "SELECT ingest_mode FROM servers WHERE id = '{db_server_id}'"
            )
            .await,
            "Active",
            "{level}: ingestion is activated"
        );
        assert_eq!(active_of(&built, "db_server_id").await, "1", "{level}");
        assert_eq!(
            scalar(
                &built,
                "SELECT license_id::text || ' ' || activates_at::text \
                 FROM server_license_assignments \
                 WHERE server_id = '{db_server_id}' AND deactivated_at IS NULL"
            )
            .await,
            format!("{id} 2020-01-01"),
            "{level}: the one active assignment is the new licence's, from its start date"
        );
    }
}

/// Issuing again for a server replaces its current assignment: after every issue exactly one
/// assignment of the server is active and it is the newest licence's; the ones it replaced are
/// deactivated today and kept; another server's assignments are not touched. (VEZHA-46 pinned
/// 2 -> 3 active assignments for web-01.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_repeated_issue_leaves_exactly_one_active_assignment() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    assert_eq!(
        active_of(&built, "server_id").await,
        "2",
        "the fixture's web-01 holds two active assignments"
    );
    let others_sql = "SELECT string_agg(id::text || ':' || coalesce(deactivated_at::text, '-'), \
                      ',' ORDER BY id) FROM server_license_assignments \
                      WHERE server_id <> '{server_id}'";
    let others = scalar(&built, others_sql).await;
    for round in 1..=3 {
        let ok = issue(
            &built,
            ISSUE_LICENSE,
            "Level720",
            "2020-01-01",
            "2120-01-01",
        )
        .await;
        assert_eq!(
            ok.status,
            StatusCode::CREATED,
            "round {round}: {}",
            ok.text()
        );
        let id = ok.json()["id"].as_str().unwrap().to_string();
        assert_eq!(active_of(&built, "server_id").await, "1", "round {round}");
        assert_eq!(
            scalar(
                &built,
                "SELECT license_id::text FROM server_license_assignments \
                 WHERE server_id = '{server_id}' AND deactivated_at IS NULL"
            )
            .await,
            id,
            "round {round}: the active assignment is the new licence's"
        );
        assert_eq!(
            scalar(
                &built,
                "SELECT count(*)::text FROM server_license_assignments \
                 WHERE server_id = '{server_id}'"
            )
            .await,
            (2 + round).to_string(),
            "round {round}: replaced assignments are kept, not deleted"
        );
        assert_eq!(
            scalar(
                &built,
                "SELECT count(*)::text FROM server_license_assignments \
                 WHERE server_id = '{server_id}' AND deactivated_at = CURRENT_DATE"
            )
            .await,
            (1 + round).to_string(),
            "round {round}: every replaced assignment is deactivated today"
        );
    }
    assert_eq!(
        scalar(&built, others_sql).await,
        others,
        "other servers' assignments are untouched"
    );
}

/// Four issues at once for one server, and four for another: every one answers 201 with its own
/// licence, each licence has exactly one assignment, and exactly one assignment of each server is
/// active, one of its four new licences'. The pool shares one connection, so the statements
/// queue on it; each is one statement, so none can see another's half-done state.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn four_concurrent_issues_leave_one_active_assignment_and_consistent_rows() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let levels = ["Total", "Level360", "Level720", "Free"];
    let licences_before: i64 = scalar(&built, "SELECT count(*)::text FROM licenses")
        .await
        .parse()
        .unwrap();
    let answers = futures_util::future::join_all(levels.iter().flat_map(|level| {
        [ISSUE_LICENSE, ISSUE_DB_SERVER]
            .into_iter()
            .map(|path| issue(&built, path, level, "2020-01-01", "2120-01-01"))
    }))
    .await;
    let mut ids = Vec::new();
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text());
        ids.push(answer.json()["id"].as_str().unwrap().to_string());
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 8, "eight different licences");
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM licenses").await,
        (licences_before + 8).to_string()
    );
    let list = ids.join(",");
    for server in ["server_id", "db_server_id"] {
        assert_eq!(active_of(&built, server).await, "1", "{server}");
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM server_license_assignments sla \
                     WHERE sla.server_id = '{{{server}}}' AND sla.deactivated_at IS NULL \
                       AND sla.license_id::text = ANY(string_to_array('{list}', ','))"
                )
            )
            .await,
            "1",
            "{server}: the active assignment is one of the new licences'"
        );
    }
    // every new licence has exactly one assignment
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM licenses l \
                 WHERE l.id::text = ANY(string_to_array('{list}', ',')) \
                   AND (SELECT count(*) FROM server_license_assignments sla \
                        WHERE sla.license_id = l.id) = 1"
            )
        )
        .await,
        "8",
        "one assignment per new licence"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{server_id}'"
        )
        .await,
        "6",
        "web-01: its two old assignments and the four new ones"
    );
}

/// Failure injection: a trigger raises on the assignment insert (the second write of the old
/// handler, the third step of the statement now). The answer is the 500, and NOTHING is left of
/// the issue: no licence row, no assignment, the current assignments are still active, ingestion
/// of the ignored server is still 'Ignore'. With the trigger gone the same call works, so the
/// trigger was the only cause.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_assignment_insert_leaves_no_licence_and_no_other_change() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = issue_state(&built).await;
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha85-fault")
        .await
        .expect("connect");
    probe
        .batch_execute(
            "CREATE FUNCTION vezha85_fail_assignment() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted assignment failure'; END $f$; \
             CREATE TRIGGER vezha85_fail_assignment BEFORE INSERT ON server_license_assignments \
             FOR EACH ROW EXECUTE FUNCTION vezha85_fail_assignment();",
        )
        .await
        .expect("plant the failing assignment table");
    for path in [ISSUE_LICENSE, ISSUE_DB_SERVER] {
        let failed = issue(&built, path, "Level720", "2020-01-01", "2120-01-01").await;
        assert_eq!(
            failed.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            failed.text()
        );
        assert_eq!(code_of(&failed).as_deref(), Some("0x00FF0002"));
        assert!(
            !failed.text().contains("planted"),
            "the database's text is not shown: {}",
            failed.text()
        );
        assert_eq!(
            issue_state(&built).await,
            before,
            "nothing of the failed issue is left"
        );
    }
    probe
        .batch_execute("DROP TRIGGER vezha85_fail_assignment ON server_license_assignments;")
        .await
        .expect("remove the trigger");
    let ok = issue(
        &built,
        ISSUE_DB_SERVER,
        "Level720",
        "2020-01-01",
        "2120-01-01",
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    assert_ne!(issue_state(&built).await, before);
}

/// The VEZHA-162 resolver, on the rows the route leaves: a licence issued to a server that holds
/// none (db-01: a cancelled licence) is the one it resolves; a licence issued to web-01 REPLACES
/// the Total one it held (the highest level wins among the assignments in force, so before this
/// ticket the replaced Total kept winning over a Level360 issued later).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_resolver_sees_the_issued_licence_and_not_the_replaced_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (web, db_server) = (fixture.id("server_id"), fixture.id("db_server_id"));
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha85-resolver")
        .await
        .unwrap();
    let licence_of = |server: Uuid| {
        let probe = &probe;
        async move {
            crate::grpc_modes::load_licence_of_server(probe, server)
                .await
                .expect("load the licence of the server")
                .licence
        }
    };
    assert_eq!(
        licence_of(web).await.map(|l| l.level),
        Some(crate::licence_resolver::Level::Total)
    );
    assert!(licence_of(db_server).await.is_none());

    let on_db = issue(
        &built,
        ISSUE_DB_SERVER,
        "Level720",
        "2020-01-01",
        "2120-01-01",
    )
    .await;
    assert_eq!(on_db.status, StatusCode::CREATED, "{}", on_db.text());
    let seen = licence_of(db_server).await.expect("db-01 is now licensed");
    assert_eq!(seen.level, crate::licence_resolver::Level::L720);
    assert_eq!(
        crate::datetime::day_to_string(seen.expires_on),
        "2120-01-01"
    );

    let on_web = issue(
        &built,
        ISSUE_LICENSE,
        "Level360",
        "2020-01-01",
        "2110-06-30",
    )
    .await;
    assert_eq!(on_web.status, StatusCode::CREATED, "{}", on_web.text());
    let seen = licence_of(web).await.expect("web-01 is still licensed");
    assert_eq!(
        seen.level,
        crate::licence_resolver::Level::L360,
        "the licence issued last replaced the Total one"
    );
    assert_eq!(
        crate::datetime::day_to_string(seen.expires_on),
        "2110-06-30"
    );
}

/// The refusals of a non-admin are the same bytes with a bad body as with a good one, and write
/// nothing: authorisation is judged before the body's level and dates.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_non_admin_gets_the_same_bytes_whatever_the_body() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let before = issue_state(&built).await;
    for who in [
        None,
        Some(Who::User),
        Some(Who::Owner),
        Some(Who::ClusterAdmin),
        Some(Who::Manager),
        Some(Who::Viewer),
        Some(Who::Outsider),
        Some(Who::Blocked),
        Some(Who::Deleted),
    ] {
        let good = call(&built, who, "POST", ISSUE_LICENSE, Some(ISSUE_BODY)).await;
        for body in [
            issue_body("Platinum", "2020-01-01", "2120-01-01"),
            issue_body("Total", "2021-01-01", "2020-01-01"),
        ] {
            let bad = call(&built, who, "POST", ISSUE_LICENSE, Some(&body)).await;
            assert_eq!(bad.status, good.status, "{who:?}: {body}");
            assert_eq!(bad.text(), good.text(), "{who:?}: {body}");
        }
    }
    assert_eq!(issue_state(&built).await, before, "nothing was written");
}

/// The plain tier, no database: the writes of the issue are ONE statement (a `WITH` of the
/// activation, the deactivation and the two inserts: no `BEGIN`, no second statement), and the
/// handler runs it once, after its refusals.
#[test]
fn the_issue_is_one_statement_and_the_handler_refuses_before_running_it() {
    let sql = crate::ISSUE_LICENSE_SQL;
    assert!(sql.starts_with("WITH "), "{sql}");
    assert!(!sql.contains(';'), "one statement only: {sql}");
    for part in [
        "UPDATE servers SET ingest_mode = 'Active'",
        "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE",
        "INSERT INTO licenses",
        "INSERT INTO server_license_assignments",
    ] {
        assert_eq!(sql.matches(part).count(), 1, "{part}");
    }
    assert!(!sql.to_uppercase().contains("BEGIN"));

    let source = include_str!("main.rs");
    let start = source.find("async fn issue_license_to_server(").unwrap();
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert_eq!(body.matches("ISSUE_LICENSE_SQL").count(), 1);
    assert_eq!(body.matches(".execute(").count(), 0, "no second write");
    // FLIPPED (VEZHA-33 S1, D3, the owner-delegated decision): this pin said "no transaction"
    // because the pool shared ONE connection. With a pool of its own connections the one statement
    // is not enough for two issues on two connections (the known-gap test below, and
    // `four_concurrent_issues_leave_one_active_assignment_...`), so the handler runs the statement
    // inside a transaction that first takes the server's advisory lock. The statement itself is
    // still ONE statement (asserted above); the transaction is the handler's.
    assert_eq!(body.matches(".begin()").count(), 1, "one transaction");
    assert_eq!(body.matches(".commit()").count(), 1, "committed once");
    assert_eq!(
        body.matches("lock_server_licenses(&tx, server_id, None)")
            .count(),
        1,
        "the server's advisory lock, taken in the transaction"
    );
    assert!(
        body.find(".begin()").unwrap() < body.find("lock_server_licenses(").unwrap()
            && body.find("lock_server_licenses(").unwrap()
                < body.find("ISSUE_LICENSE_SQL").unwrap()
            && body.find("ISSUE_LICENSE_SQL").unwrap() < body.find(".commit()").unwrap(),
        "BEGIN, then the lock, then the statement, then COMMIT"
    );
    let lock_sql = crate::LICENSE_SERVER_LOCK_SQL;
    assert!(lock_sql.contains("pg_advisory_xact_lock("), "{lock_sql}");
    assert!(
        !lock_sql.contains("pg_advisory_lock("),
        "transaction-scoped, never a session lock: {lock_sql}"
    );
    assert!(
        lock_sql.contains("'vezha:license-server:' || $1::uuid::text"),
        "keyed on the server: {lock_sql}"
    );
    let run = body.find("ISSUE_LICENSE_SQL").unwrap();
    for refusal in [
        "is_valid_license_level(&payload.level)",
        "0x00080041",
        "0x00080035",
        "0x00080036",
    ] {
        assert!(
            body.find(refusal).expect(refusal) < run,
            "{refusal} comes before the write"
        );
    }
}

// ---- VEZHA-85 QA: the limits of the one-statement issue ----

/// The limit of the one-statement issue that a single database session cannot show: two
/// sessions (two backend replicas, each with its own connection) issuing for one server. The
/// pool of ONE backend shares one connection, so its statements queue and each sees the last
/// one's rows; a second backend's statement does not. It is READ COMMITTED: the second statement
/// takes its snapshot when it STARTS, then waits for the server row the first one locked, and
/// when it goes on it has the first statement's lock but not its rows: it cannot deactivate an
/// assignment it never saw, so both new assignments stay active.
///
/// The first session runs the statement of the route in an open transaction (what a replica's
/// statement is, between its lock and its commit); the real route is the second and waits on the
/// server row; the first commits. An advisory lock taken INSIDE the statement (the guard the
/// ticket considered: `pg_advisory_xact_lock` in the first step) was tried on this test and
/// changes nothing: the snapshot is already taken when the lock is. What closes it is a lock
/// taken BEFORE the statement (a second statement: not possible on the shared connection without
/// a session lock that a cancelled request would leak) or a database guarantee (a partial unique
/// index on the active assignments of a server, which needs a migration and a clean-up of the
/// servers that already hold two: VEZHA-86). This test pins the gap as it is, so that adding
/// either guard flips it on purpose: it documents a KNOWN GAP and goes RED when a guard lands
/// (then it is rewritten to expect one active assignment, not deleted).
///
/// VEZHA-33 S1 (D3): the guard that landed is the lock BEFORE the statement, taken by the route
/// (`lock_server_licenses` inside the handler's transaction). This test still stands: its first
/// session runs the bare statement WITHOUT the lock (it stands for a writer that does not take it),
/// so it shows that the statement alone cannot close the gap and the lock is what does; the route
/// against the route is `four_concurrent_issues_leave_one_active_assignment_and_consistent_rows`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_session_that_waited_for_the_server_row_leaves_two_active_assignments_a_known_gap()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let fixture = built.fixture.as_ref().unwrap();
    let (web, owner, admin) = (
        fixture.id("server_id"),
        fixture.id("owner_user_id"),
        fixture.id("platform_admin_user_id"),
    );
    let first = connect_postgres(&url, "vezha85-session-first")
        .await
        .unwrap();
    first.batch_execute("BEGIN").await.unwrap();
    let start = crate::datetime::parse_day("2020-01-01").unwrap();
    let end = crate::datetime::parse_day("2120-01-01").unwrap();
    first
        .query_opt(
            crate::ISSUE_LICENSE_SQL,
            &[
                &web,
                &Uuid::new_v4(),
                &owner,
                &"Level720",
                &start,
                &1200_i32,
                &end,
                &admin,
                &Uuid::new_v4(),
                &None::<String>,
            ],
        )
        .await
        .expect("the first session's statement")
        .expect("a row: the server exists");

    let second = issue(&built, ISSUE_LICENSE, "Total", "2020-01-01", "2120-01-01");
    let commit_first = async {
        let probe = connect_postgres(&url, "vezha85-session-probe")
            .await
            .unwrap();
        let waited = wait_for_a_queued_statement(&probe, "WITH locked AS").await;
        assert!(
            waited.is_ok(),
            "the route's statement must be waiting for the row the first session holds, {}",
            waited.unwrap_err()
        );
        first.batch_execute("COMMIT").await.unwrap();
    };
    let (second, ()) = futures_util::future::join(second, commit_first).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.text());
    assert_eq!(
        active_of(&built, "server_id").await,
        "2",
        "KNOWN GAP: both statements' assignments are active (one backend alone leaves one)"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{server_id}' AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "2",
        "the two assignments the server held before were deactivated by the first statement"
    );
}

/// What the issue leaves behind besides the licence and the assignment: ONE audit row (VEZHA-82; it
/// wrote none before), no other server touched, no other licence changed, no other assignment of another
/// server changed. Ingestion is activated for the issued server only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_issue_writes_one_audit_row_and_touches_no_other_server_or_licence() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let audit = "SELECT count(*)::text FROM audit_log";
    let servers = "SELECT string_agg(id::text || ':' || ingest_mode, ',' ORDER BY id) \
                   FROM servers WHERE id <> '{server_id}'";
    let licences = "SELECT coalesce(string_agg(row_to_json(l)::text, ',' ORDER BY l.id), '') \
                    FROM licenses l";
    let assignments = "SELECT string_agg(id::text || ':' || coalesce(deactivated_at::text, '-'), \
                       ',' ORDER BY id) FROM server_license_assignments \
                       WHERE server_id <> '{server_id}'";
    let (audit_before, servers_before, licences_before, assignments_before) = (
        scalar(&built, audit).await,
        scalar(&built, servers).await,
        scalar(&built, licences).await,
        scalar(&built, assignments).await,
    );
    assert!(
        servers_before.contains(":Ignore"),
        "the other servers include one that is ignored (the one an issue must not switch on): {servers_before}"
    );
    let ok = issue(
        &built,
        ISSUE_LICENSE,
        "Level360",
        "2020-01-01",
        "2120-01-01",
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    let new_id = ok.json()["id"].as_str().unwrap().to_string();
    assert_eq!(
        scalar(&built, audit).await.parse::<i64>().unwrap(),
        audit_before.parse::<i64>().unwrap() + 1,
        "exactly one audit row (LicenseIssue, VEZHA-82)"
    );
    assert_eq!(
        scalar(&built, servers).await,
        servers_before,
        "other servers"
    );
    assert_eq!(
        scalar(&built, assignments).await,
        assignments_before,
        "other servers' assignments"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT coalesce(string_agg(row_to_json(l)::text, ',' ORDER BY l.id), '') \
                 FROM licenses l WHERE l.id <> '{new_id}'"
            )
        )
        .await,
        licences_before,
        "every licence that existed is unchanged"
    );
    assert_ne!(
        scalar(&built, licences).await,
        licences_before,
        "and one is new"
    );
}

/// A START DATE IN THE FUTURE, pinned (an owner decision, see TESTING.md): the issue replaces
/// ALL of the server's assignments that are not deactivated, today: the ones in force AND the
/// ones still pending (`assign_license_to_server` does the same: "Deactivate existing pending
/// assignments", `deactivated_at IS NULL`), and the new assignment activates on the licence's
/// start date. With a start date in the future the server holds NO licence until then, and
/// ingestion of an ignored server is switched to 'Active' all the same (as it always was).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_future_start_replaces_every_current_and_pending_assignment_today() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (web, db_server) = (fixture.id("server_id"), fixture.id("db_server_id"));
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha85-future")
        .await
        .unwrap();
    // an assignment of web-01 that is still pending (it begins in 30 days)
    probe
        .batch_execute(&format!(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             SELECT gen_random_uuid(), '{web}', license_id, CURRENT_DATE + 30 \
             FROM server_license_assignments WHERE server_id = '{web}' LIMIT 1"
        ))
        .await
        .unwrap();
    assert_eq!(active_of(&built, "server_id").await, "3");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{server_id}' AND deactivated_at IS NULL \
               AND activates_at > CURRENT_DATE"
        )
        .await,
        "1",
        "one of them is pending"
    );
    let licence_of = |server: Uuid| {
        let probe = &probe;
        async move {
            crate::grpc_modes::load_licence_of_server(probe, server)
                .await
                .expect("load the licence of the server")
                .licence
        }
    };
    assert!(licence_of(web).await.is_some(), "licensed before");

    let future = issue(
        &built,
        ISSUE_LICENSE,
        "Level720",
        "2999-01-01",
        "3000-01-01",
    )
    .await;
    assert_eq!(future.status, StatusCode::CREATED, "{}", future.text());
    assert_eq!(future.json()["startDate"], "2999-01-01");
    assert_eq!(active_of(&built, "server_id").await, "1");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE server_id = '{server_id}' AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "3",
        "the two in force AND the pending one are deactivated today"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT activates_at::text FROM server_license_assignments \
             WHERE server_id = '{server_id}' AND deactivated_at IS NULL"
        )
        .await,
        "2999-01-01"
    );
    assert!(
        licence_of(web).await.is_none(),
        "OWNER DECISION: until the start date the server holds no licence"
    );

    // an ignored server is activated although its licence has not begun
    assert_eq!(
        scalar(
            &built,
            "SELECT ingest_mode FROM servers WHERE id = '{db_server_id}'"
        )
        .await,
        "Ignore"
    );
    let on_db = issue(&built, ISSUE_DB_SERVER, "Total", "2999-01-01", "3000-01-01").await;
    assert_eq!(on_db.status, StatusCode::CREATED, "{}", on_db.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT ingest_mode FROM servers WHERE id = '{db_server_id}'"
        )
        .await,
        "Active"
    );
    assert!(licence_of(db_server).await.is_none());
}

// ---- VEZHA-87: the four user PUTs answer the real blockedAt / deletedAt, skip a deleted account and
// ---- write the row the UPDATE returned into the in-memory user cache ------------------------------

/// `(route suffix, body, the start of the route's UPDATE as Postgres shows it while it waits, the
/// code of the route's own "user not found" answer)`.
const USER_PUTS: [(&str, &str, &str, &str); 4] = [
    (
        "license",
        LICENSE_BODY,
        "UPDATE app_users SET license_level",
        "0x00080016",
    ),
    (
        "pause",
        PAUSE_BODY,
        "UPDATE app_users SET platform_paused",
        "0x00080018",
    ),
    (
        "ip-policy",
        IP_POLICY_BODY,
        "UPDATE app_users SET ip_mismatch_policy",
        "0x0008001B",
    ),
    (
        "role",
        ROLE_BODY,
        "UPDATE app_users SET is_admin",
        "0x0008001E",
    ),
];

fn user_put_path(id: impl std::fmt::Display, suffix: &str) -> String {
    format!("/api/platform-admin/users/{id}/{suffix}")
}

fn user_not_found_body(code: &str) -> String {
    format!(r#"{{"code":"{code}","error":"user not found"}}"#)
}

/// The columns a user PUT may write, as one text; `blocked_at` / `deleted_at` are shown too.
async fn user_columns(built: &Built, id: Uuid) -> String {
    scalar(
        built,
        &format!(
            "SELECT concat_ws(' | ', license_level, coalesce(license_expires_at::text, '-'), \
             platform_paused::text, ip_mismatch_policy, is_admin::text, \
             coalesce(blocked_at::text, '-'), coalesce(deleted_at::text, '-')) \
             FROM app_users WHERE id = '{id}'"
        ),
    )
    .await
}

/// The user's entry of the in-memory cache (`None` = no entry).
async fn cached_user(built: &Built, id: Uuid) -> Option<crate::User> {
    built.app.state.store.read().await.users.get(&id).cloned()
}

/// The entry as the JSON an admin answer carries.
fn cached_json(user: &Option<crate::User>) -> Option<serde_json::Value> {
    user.as_ref()
        .map(|user| serde_json::to_value(crate::admin_user_to_response(user)).unwrap())
}

/// `PUT route` as the platform admin while its UPDATE is held at the row lock of user `id` by
/// another session; once the handler's UPDATE (a statement starting with `waiting_statement`) is
/// queued behind the lock, the other session runs `rival_sql` and commits. Deterministic: the
/// order of the two writers is fixed by the lock, not by timing. The lock is always released, so a
/// failed wait cannot hang the handler.
async fn put_held_at_the_row_lock(
    built: &Built,
    id: Uuid,
    route: &str,
    body: &str,
    waiting_statement: &str,
    rival_sql: &str,
) -> crate::http_harness::HttpResponse {
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-rival").await.unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher").await.unwrap();
    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM app_users WHERE id = '{id}' FOR UPDATE;"
        ))
        .await
        .unwrap();
    let request = call(built, Some(Who::Admin), "PUT", route, Some(body));
    let rival_commits = async {
        let waited = wait_for_a_queued_statement(&watcher, waiting_statement).await;
        rival
            .batch_execute(&format!("{rival_sql}; COMMIT;"))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the handler's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(request, rival_commits);
    answer
}

/// A blocked account: each of the four PUTs answers its real `blockedAt` (the instant the customer
/// list shows, formatted by the same helper) and a null `deletedAt`, and the user cache entry
/// carries the same two values, not the defaults of a row that was never asked for them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_four_user_puts_answer_the_real_blocked_at_of_a_blocked_account_and_cache_it() {
    assert_clean_environment();
    for (suffix, body, _, _) in USER_PUTS {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let blocked = built.fixture.as_ref().unwrap().id("blocked_user_id");
        let listed = listed_blocked_at(&built, blocked)
            .await
            .expect("the fixture user is listed as blocked");
        assert!(listed.starts_with("2025-01-01T00:00:00"), "{listed}");

        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(blocked, suffix),
            Some(body),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{suffix}: {}", answer.text());
        let json = answer.json();
        assert_eq!(
            json["blockedAt"].as_str(),
            Some(listed.as_str()),
            "{suffix}: the answer shows the account's blockedAt"
        );
        assert!(json["deletedAt"].is_null(), "{suffix}: {json}");
        assert_eq!(json["id"].as_str(), Some(blocked.to_string().as_str()));

        let cached = cached_user(&built, blocked)
            .await
            .unwrap_or_else(|| panic!("{suffix}: no cache entry"));
        assert_eq!(
            cached.blocked_at.map(crate::to_rfc3339).as_deref(),
            Some(listed.as_str()),
            "{suffix}: the cache entry carries the real blocked_at"
        );
        assert!(cached.deleted_at.is_none(), "{suffix}");
        assert_eq!(
            cached_json(&Some(cached)).unwrap(),
            json,
            "{suffix}: the cache entry is the row the answer was built from"
        );
        assert!(
            blocked_at_is_first_block(&built, blocked).await,
            "{suffix}: the write left the stored time alone"
        );
    }
}

/// A deleted account is not modified by any of the four PUTs: the route's own 404 for an unknown
/// user (the same status, code and text as for an id that never existed), the row is exactly as it
/// was (still deleted) and no cache entry appears for it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_deleted_account_is_not_modified_by_the_four_user_puts_and_answers_the_unknown_user_404()
{
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let deleted = built.fixture.as_ref().unwrap().id("deleted_user_id");
    let before = user_columns(&built, deleted).await;
    assert!(
        !before.ends_with(" | -"),
        "the fixture user is deleted: {before}"
    );
    assert!(cached_user(&built, deleted).await.is_none());
    let unknown = "00000000-0000-4000-8000-00000000dead";

    for (suffix, body, _, code) in USER_PUTS {
        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(deleted, suffix),
            Some(body),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{suffix}: {}",
            answer.text()
        );
        assert_eq!(answer.text(), user_not_found_body(code), "{suffix}");
        let never_existed = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(unknown, suffix),
            Some(body),
        )
        .await;
        assert_eq!(
            (answer.status, answer.text()),
            (never_existed.status, never_existed.text()),
            "{suffix}: a deleted user answers like an unknown one"
        );
        assert_eq!(
            user_columns(&built, deleted).await,
            before,
            "{suffix}: the deleted row is untouched"
        );
        assert!(
            cached_user(&built, deleted).await.is_none(),
            "{suffix}: no cache entry for a deleted account"
        );
    }
}

/// An active account is updated as before: the answer shows the new value with null blockedAt and
/// deletedAt, the row has it, and the cache entry is the answer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_active_account_is_updated_by_the_four_user_puts_and_its_cache_entry_is_the_row() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    let expected = [
        ("licenseLevel", serde_json::json!("Level360")),
        ("platformPaused", serde_json::json!(true)),
        ("ipMismatchPolicy", serde_json::json!("Deny")),
        ("isPlatformAdmin", serde_json::json!(true)),
    ];
    for ((suffix, body, _, _), (field, value)) in USER_PUTS.into_iter().zip(expected) {
        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(outsider, suffix),
            Some(body),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{suffix}: {}", answer.text());
        let json = answer.json();
        assert_eq!(json[field], value, "{suffix}");
        assert!(json["blockedAt"].is_null(), "{suffix}: {json}");
        assert!(json["deletedAt"].is_null(), "{suffix}: {json}");
        assert_eq!(
            cached_json(&cached_user(&built, outsider).await),
            Some(json),
            "{suffix}: the cache entry is the answer"
        );
    }
    let columns = user_columns(&built, outsider).await;
    assert!(
        columns.starts_with("Level360 | 2030-01-01")
            && columns.ends_with(" | true | Deny | true | - | -"),
        "{columns}"
    );
}

/// The race, without luck: each PUT's UPDATE is held at the row lock while another session BLOCKS
/// the account and commits. The held statement must then answer, and the cache must hold, the
/// blocked_at that session wrote (an UPDATE that returned no such column, or a cache entry made
/// from a row read before the lock, shows no block).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_user_put_held_at_the_row_lock_answers_and_caches_the_block_committed_meanwhile() {
    assert_clean_environment();
    for (suffix, body, waiting, _) in USER_PUTS {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
        assert_eq!(listed_blocked_at(&built, outsider).await, None);
        let answer = put_held_at_the_row_lock(
            &built,
            outsider,
            &user_put_path(outsider, suffix),
            body,
            waiting,
            &format!(
                "UPDATE app_users SET blocked_at = TIMESTAMPTZ '{FIRST_BLOCK}' WHERE id = '{outsider}'"
            ),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{suffix}: {}", answer.text());
        let json = answer.json();
        let listed = listed_blocked_at(&built, outsider)
            .await
            .expect("the block is committed");
        assert_eq!(
            json["blockedAt"].as_str(),
            Some(listed.as_str()),
            "{suffix}: the answer shows the block that committed first"
        );
        let cached = cached_user(&built, outsider).await.expect("cache entry");
        assert_eq!(
            cached.blocked_at.map(crate::to_rfc3339).as_deref(),
            Some(listed.as_str()),
            "{suffix}: the cache entry shows it too"
        );
        assert!(
            blocked_at_is_first_block(&built, outsider).await,
            "{suffix}: the PUT did not move the block time"
        );
    }
}

/// The other half: another session DELETES the account and commits while the PUT's UPDATE waits at
/// the row lock. The statement re-checks `deleted_at IS NULL` after the lock, so it writes nothing,
/// the answer is the 404, and the cache entry is not touched.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_user_put_held_at_the_row_lock_does_not_touch_an_account_deleted_meanwhile() {
    assert_clean_environment();
    for (suffix, body, waiting, code) in USER_PUTS {
        let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
        let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
        let cache_before = cached_json(&cached_user(&built, outsider).await);
        let columns_before = user_columns(&built, outsider).await;
        let answer = put_held_at_the_row_lock(
            &built,
            outsider,
            &user_put_path(outsider, suffix),
            body,
            waiting,
            &format!("UPDATE app_users SET deleted_at = NOW() WHERE id = '{outsider}'"),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{suffix}: {}",
            answer.text()
        );
        assert_eq!(answer.text(), user_not_found_body(code), "{suffix}");
        let after = user_columns(&built, outsider).await;
        let deleted_at = after.rsplit(" | ").next().unwrap();
        assert_ne!(deleted_at, "-", "{suffix}: the delete committed: {after}");
        assert_eq!(
            after.strip_suffix(deleted_at),
            columns_before.strip_suffix("-"),
            "{suffix}: the PUT wrote nothing: {columns_before} -> {after}"
        );
        assert_eq!(
            cached_json(&cached_user(&built, outsider).await),
            cache_before,
            "{suffix}: the cache entry was not written"
        );
    }
}

/// Without a database (the dev fallback) the same rules hold for the in-memory store: a blocked
/// user's answer shows its blockedAt, a deleted one is the route's own 404 and is left as it was.
#[tokio::test]
async fn the_four_user_puts_without_a_database_show_blocked_at_and_skip_a_deleted_user() {
    assert_clean_environment();
    let built = build_memory_app(Env::Plain, &TestDirs::create()).await;
    let token = built.app.stub.mint(&token_spec(Who::Admin, None));
    let at = crate::datetime::from_unix(1_700_000_000, 0).expect("a valid instant");
    let user = |name: &str, blocked_at, deleted_at| crate::User {
        id: Uuid::new_v4(),
        email: format!("{name}@vezha.test"),
        password: String::new(),
        name: name.to_string(),
        is_admin: false,
        created_at: at,
        license_level: "Total".to_string(),
        license_expires_at: None,
        platform_paused: false,
        ip_mismatch_policy: "Allow".to_string(),
        blocked_at,
        deleted_at,
    };
    let blocked = user("blocked", Some(at), None);
    let deleted = user("deleted", None, Some(at));
    let (blocked_id, deleted_id) = (blocked.id, deleted.id);
    {
        let mut store = built.app.state.store.write().await;
        store.users.insert(blocked_id, blocked);
        store.users.insert(deleted_id, deleted);
    }
    let put = |id: Uuid, suffix: &str, body: &str| {
        let request = TestRequest::new("PUT", &user_put_path(id, suffix))
            .client_ip(&next_client_ip())
            .bearer(&token)
            .json_body(body);
        built.app.fetch(request)
    };
    for (suffix, body, _, _) in USER_PUTS {
        let answer = put(blocked_id, suffix, body).await;
        assert_eq!(answer.status, StatusCode::OK, "{suffix}: {}", answer.text());
        assert_eq!(
            answer.json()["blockedAt"].as_str(),
            Some("2023-11-14T22:13:20+00:00"),
            "{suffix}"
        );
        assert!(answer.json()["deletedAt"].is_null(), "{suffix}");
    }
    let in_memory_code = |suffix: &str| match suffix {
        "license" => "0x00080017",
        "pause" => "0x00080019",
        "ip-policy" => "0x0008001C",
        _ => "0x0008001F",
    };
    let before = cached_json(&cached_user(&built, deleted_id).await);
    for (suffix, body, _, _) in USER_PUTS {
        let answer = put(deleted_id, suffix, body).await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "{suffix}: {}",
            answer.text()
        );
        assert_eq!(
            answer.text(),
            user_not_found_body(in_memory_code(suffix)),
            "{suffix}"
        );
        assert_eq!(
            cached_json(&cached_user(&built, deleted_id).await),
            before,
            "{suffix}: the deleted user is as it was"
        );
    }
}

// ---- VEZHA-87 QA: the legacy mirror (ensure_legacy_user_row) ----------------------------------------

/// The legacy `customers` / `users` mirror (`ensure_legacy_user_row`, run by license, pause and
/// ip-policy after the UPDATE). The tables exist only on an old deployment, so the suite creates
/// minimal ones. An active account is mirrored; a deleted one is refused (404) BEFORE the mirror
/// runs and leaves no legacy row, where an unguarded UPDATE used to mirror the tombstone's data.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_mirror_follows_an_active_account_and_is_not_made_for_a_deleted_one() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let admin = connect_postgres(&url, "admin-suite-legacy").await.unwrap();
    admin
        .batch_execute(
            "CREATE TABLE customers (id uuid PRIMARY KEY, name text, license_level text, \
               license_expires_at timestamptz, platform_paused boolean, created_at timestamptz); \
             CREATE TABLE users (id uuid PRIMARY KEY, email text, password_hash text, name text, \
               is_platform_admin boolean, created_at timestamptz, updated_at timestamptz, \
               customer_id uuid)",
        )
        .await
        .unwrap();
    let outsider = built.fixture.as_ref().unwrap().id("outsider_user_id");
    let deleted = built.fixture.as_ref().unwrap().id("deleted_user_id");
    for (suffix, body, _, _) in USER_PUTS.into_iter().take(3) {
        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(outsider, suffix),
            Some(body),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{suffix}: {}", answer.text());
    }
    let mirrored = scalar(
        &built,
        &format!(
            "SELECT license_level || ' ' || platform_paused::text FROM customers \
             WHERE id = '{outsider}'"
        ),
    )
    .await;
    assert_eq!(mirrored, "Level360 true", "the active account is mirrored");
    for (suffix, body, _, code) in USER_PUTS.into_iter().take(3) {
        let answer = call(
            &built,
            Some(Who::Admin),
            "PUT",
            &user_put_path(deleted, suffix),
            Some(body),
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{suffix}");
        assert_eq!(answer.text(), user_not_found_body(code), "{suffix}");
    }
    let legacy_rows = scalar(
        &built,
        &format!(
            "SELECT (SELECT count(*) FROM customers WHERE id = '{deleted}')::text || '/' || \
             (SELECT count(*) FROM users WHERE id = '{deleted}')::text"
        ),
    )
    .await;
    assert_eq!(legacy_rows, "0/0", "no legacy row for a deleted account");
}

// ---- VEZHA-93: the read models carry what the platform already knows -------------------------

/// Runs `sql` (`{name}` are fixture ids) on a probe connection.
async fn exec_sql(built: &Built, sql: &str) {
    built.exec_sql("admin-suite-probe-93", sql).await;
}

/// The row of GET users for `id`, or `None` when the list does not show the user.
async fn listed_user(built: &Built, id: Uuid) -> Option<serde_json::Value> {
    let list = call(built, Some(Who::Admin), "GET", USERS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    list.json()
        .as_array()
        .expect("an array")
        .iter()
        .find(|row| row["id"].as_str() == Some(id.to_string().as_str()))
        .cloned()
}

/// GET users shows `blockedAt` (it carried no such field): the time of the first block, the same
/// value the customer list and the answers of the user updates carry (one mapper), `null` for a
/// user who is not blocked and again after an unblock; a deleted user is still not listed at
/// all (so there is no `deletedAt`: it could only ever be `null`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_user_list_shows_blocked_at_like_the_customer_list_and_the_user_updates() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    let blocked = fixture.id("blocked_user_id");
    let owner = fixture.id("owner_user_id");
    let outsider = fixture.id("outsider_user_id");
    let deleted = fixture.id("deleted_user_id");

    let row = listed_user(&built, blocked)
        .await
        .expect("the blocked user is listed");
    let at = row["blockedAt"]
        .as_str()
        .expect("a blocked user has blockedAt");
    assert_eq!(
        Some(at.to_string()),
        listed_blocked_at(&built, blocked).await,
        "the user list and the customer list tell the same instant"
    );
    assert!(at.starts_with("2025-01-01T00:00:00"), "{at}");
    let put = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/users/{blocked_user_id}/pause",
        Some(PAUSE_BODY),
    )
    .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(
        put.json()["blockedAt"].as_str(),
        Some(at),
        "a row of the list matches the answer of a user update"
    );
    let owner_row = listed_user(&built, owner)
        .await
        .expect("the owner is listed");
    assert!(
        owner_row
            .get("blockedAt")
            .is_some_and(serde_json::Value::is_null),
        "an unblocked user has blockedAt: null (the key is there): {owner_row}"
    );
    assert!(
        listed_user(&built, deleted).await.is_none(),
        "a deleted user is not listed (as before)"
    );

    // a block shows at once, an unblock takes it off again
    let block = call(&built, Some(Who::Admin), "POST", CUSTOMER_BLOCK, None).await;
    assert_eq!(block.status, StatusCode::NO_CONTENT, "{}", block.text());
    let after_block = listed_user(&built, outsider).await.expect("listed");
    assert!(after_block["blockedAt"].is_string(), "{after_block}");
    assert_eq!(
        after_block["blockedAt"].as_str().map(str::to_string),
        listed_blocked_at(&built, outsider).await
    );
    let unblock = call(&built, Some(Who::Admin), "POST", OUTSIDER_UNBLOCK, None).await;
    assert_eq!(unblock.status, StatusCode::NO_CONTENT, "{}", unblock.text());
    let after_unblock = listed_user(&built, outsider).await.expect("listed");
    assert!(after_unblock["blockedAt"].is_null(), "{after_unblock}");
}

type ClusterServerFacts = (Option<String>, Option<String>, Option<String>);

/// `(activeLicenseLevel, activeLicenseId, lastSeenAt)` of each server by name, as the servers of
/// GET clusters carry them.
async fn cluster_list_servers(
    built: &Built,
) -> std::collections::BTreeMap<String, ClusterServerFacts> {
    let list = call(built, Some(Who::Admin), "GET", CLUSTERS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    let text = |value: &serde_json::Value| value.as_str().map(str::to_string);
    list.json()
        .as_array()
        .expect("an array")
        .iter()
        .flat_map(|cluster| cluster["servers"].as_array().expect("servers").clone())
        .map(|server| {
            (
                server["name"].as_str().expect("a name").to_string(),
                (
                    text(&server["activeLicenseLevel"]),
                    text(&server["activeLicenseId"]),
                    text(&server["lastSeenAt"]),
                ),
            )
        })
        .collect()
}

/// The licence of each server as the platform-admin server list (VEZHA-100) shows it.
async fn server_list_licences(
    built: &Built,
) -> std::collections::BTreeMap<String, (Option<String>, Option<String>)> {
    let list = call(built, Some(Who::Admin), "GET", SERVERS, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    let text = |value: &serde_json::Value| value.as_str().map(str::to_string);
    list.json()
        .as_array()
        .expect("an array")
        .iter()
        .map(|server| {
            (
                server["name"].as_str().expect("a name").to_string(),
                (
                    text(&server["activeLicenseLevel"]),
                    text(&server["activeLicenseId"]),
                ),
            )
        })
        .collect()
}

fn licence_of(
    facts: &std::collections::BTreeMap<String, ClusterServerFacts>,
) -> std::collections::BTreeMap<String, (Option<String>, Option<String>)> {
    facts
        .iter()
        .map(|(name, (level, id, _))| (name.clone(), (level.clone(), id.clone())))
        .collect()
}

/// The servers of GET clusters carry the active licence (they were all `null`): the one the
/// server list shows, from the same loader and predicate (VEZHA-100), in the same spelling, for
/// every server. A paused, expired, not yet started, cancelled, deleted, deactivated or not yet
/// activated licence is not shown; `lastSeenAt` is the stored instant (null when never heard).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_list_shows_each_servers_active_licence_the_server_list_shows_and_its_last_seen_at()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let fixture = built.fixture.as_ref().expect("a fixture");
    let total = fixture.id("license_id").to_string();

    let servers = server_list_licences(&built).await;
    let in_clusters = cluster_list_servers(&built).await;
    assert_eq!(servers.len(), 4, "{servers:?}");
    assert_eq!(
        licence_of(&in_clusters),
        servers,
        "both lists show the same licence of every server"
    );
    assert_eq!(
        in_clusters["web-01"].0.as_deref(),
        Some("Total"),
        "web-01 holds an active Total licence (and a newer one that is deleted)"
    );
    assert_eq!(in_clusters["web-01"].1.as_deref(), Some(total.as_str()));
    for name in ["db-01", "b-01", "app-01"] {
        assert_eq!(
            (
                in_clusters[name].0.as_deref(),
                in_clusters[name].1.as_deref()
            ),
            (None, None),
            "{name}: its assignments are cancelled, deactivated or not begun"
        );
    }
    assert!(
        in_clusters["web-01"].2.is_some(),
        "the fixture heard web-01"
    );
    assert_eq!(in_clusters["db-01"].2, None, "db-01 was never heard");

    // licences that must not show: paused, expired, not started (each assigned and begun)
    exec_sql(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                               created_by_user_id, paused_at, pause_reason) VALUES \
           ('00000093-0000-4000-8000-000000000001', '{owner_user_id}', 'Level720', '2020-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}', NOW(), 'overdue'), \
           ('00000093-0000-4000-8000-000000000002', '{owner_user_id}', 'Level720', '2019-01-01', 12, \
            '2020-02-01', '{platform_admin_user_id}', NULL, NULL), \
           ('00000093-0000-4000-8000-000000000003', '{owner_user_id}', 'Level720', '2099-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}', NULL, NULL); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES \
           (gen_random_uuid(), '{pending_server_id}', '00000093-0000-4000-8000-000000000001', '2020-06-01'), \
           (gen_random_uuid(), '{db_server_id}', '00000093-0000-4000-8000-000000000002', '2020-06-01'), \
           (gen_random_uuid(), '{other_server_id}', '00000093-0000-4000-8000-000000000003', '2020-06-01');",
    )
    .await;
    let not_shown = cluster_list_servers(&built).await;
    for name in ["db-01", "b-01", "app-01"] {
        assert_eq!(
            (not_shown[name].0.as_deref(), not_shown[name].1.as_deref()),
            (None, None),
            "{name}: a paused, an expired and a not yet started licence is not the active one"
        );
    }

    // an active licence of another level, in its stored spelling, and a heard server
    exec_sql(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                               created_by_user_id) VALUES \
           ('00000093-0000-4000-8000-000000000004', '{owner_user_id}', 'Level360', '2020-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES \
           (gen_random_uuid(), '{db_server_id}', '00000093-0000-4000-8000-000000000004', '2021-01-01'); \
         UPDATE servers SET last_seen_at = TIMESTAMPTZ '2025-03-04 05:06:07+00' WHERE id = '{db_server_id}';",
    )
    .await;
    let shown = cluster_list_servers(&built).await;
    assert_eq!(
        (shown["db-01"].0.as_deref(), shown["db-01"].1.as_deref()),
        (
            Some("Level360"),
            Some("00000093-0000-4000-8000-000000000004")
        ),
        "the level as stored, the id of the licence"
    );
    assert_eq!(
        shown["db-01"].2.as_deref(),
        Some("2025-03-04T05:06:07+00:00")
    );
    assert_eq!(
        licence_of(&shown),
        server_list_licences(&built).await,
        "still the same as the server list"
    );
}

/// VEZHA-93 QA: a server that holds two licences in force at once shows, in the cluster list as
/// in the server list (VEZHA-100), the one of the NEWEST activation, not the highest level: both
/// lists read one loader and one predicate (`first_in_force`), whose order is the list's, while
/// the level the agent is told (`resolve_effective_licence`) is the highest. The licence of an
/// older activation that ranks higher must not show up in the cluster list.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_list_shows_the_newest_licence_in_force_when_a_server_holds_two() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    exec_sql(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                               created_by_user_id) VALUES \
           ('00000093-0000-4000-8000-0000000000a1', '{owner_user_id}', 'Total', '2020-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}'), \
           ('00000093-0000-4000-8000-0000000000a2', '{owner_user_id}', 'Level360', '2020-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}'), \
           ('00000093-0000-4000-8000-0000000000a3', '{owner_user_id}', 'Level720', '2020-01-01', 12, \
            '2099-12-31', '{platform_admin_user_id}'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES \
           (gen_random_uuid(), '{db_server_id}', '00000093-0000-4000-8000-0000000000a1', '2020-06-01'), \
           (gen_random_uuid(), '{db_server_id}', '00000093-0000-4000-8000-0000000000a2', '2021-06-01'), \
           (gen_random_uuid(), '{other_server_id}', '00000093-0000-4000-8000-0000000000a2', '2020-06-01'), \
           (gen_random_uuid(), '{other_server_id}', '00000093-0000-4000-8000-0000000000a3', '2021-06-01');",
    )
    .await;
    let in_clusters = cluster_list_servers(&built).await;
    assert_eq!(
        licence_of(&in_clusters),
        server_list_licences(&built).await,
        "both lists show the same licence of every server"
    );
    assert_eq!(
        (
            in_clusters["db-01"].0.as_deref(),
            in_clusters["db-01"].1.as_deref()
        ),
        (
            Some("Level360"),
            Some("00000093-0000-4000-8000-0000000000a2")
        ),
        "two licences in force: the newer activation shows although Total ranks higher"
    );
    assert_eq!(
        (
            in_clusters["b-01"].0.as_deref(),
            in_clusters["b-01"].1.as_deref()
        ),
        (
            Some("Level720"),
            Some("00000093-0000-4000-8000-0000000000a3")
        ),
        "the newest activation again"
    );
}

// ---- VEZHA-86: the licence lifecycle is consistent (delete, pause, the cluster count) --------

/// The plain tier, no database: the delete of a licence is ONE statement (the delete and the
/// deactivation of its assignments as `WITH` steps: no `BEGIN`, no second statement), and the
/// handler runs it once and writes nothing else.
#[test]
fn the_licence_delete_is_one_statement_that_also_deactivates_the_assignments() {
    let sql = crate::DELETE_LICENSE_SQL;
    assert!(sql.starts_with("WITH "), "{sql}");
    assert!(!sql.contains(';'), "one statement only: {sql}");
    for part in [
        "UPDATE licenses SET deleted_at = NOW()",
        "UPDATE server_license_assignments SET deactivated_at = CURRENT_DATE",
    ] {
        assert_eq!(sql.matches(part).count(), 1, "{part}");
    }
    // VEZHA-86 QA: the WHERE of each step is part of the contract, so a step that is neutralised
    // in place (`WHERE false`, a dropped filter) cannot keep this test green: the delete takes
    // the licence by id and only while it is not deleted, the deactivation takes the rows of the
    // licence that this very statement deleted and only the ones not yet deactivated.
    for part in [
        "WHERE id = $1 AND deleted_at IS NULL RETURNING id",
        "WHERE license_id IN (SELECT id FROM deleted) AND deactivated_at IS NULL RETURNING id",
    ] {
        assert_eq!(sql.matches(part).count(), 1, "{part}: {sql}");
    }
    assert!(sql.ends_with(") SELECT id FROM deleted"), "{sql}");
    assert!(!sql.contains("false") && !sql.contains("1 = 0"), "{sql}");
    assert!(!sql.to_uppercase().contains("BEGIN"));

    let source = include_str!("main.rs");
    let start = source.find("async fn delete_license(").unwrap();
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert_eq!(body.matches("DELETE_LICENSE_SQL").count(), 1);
    assert_eq!(body.matches(".execute(").count(), 0, "no second write");
    assert!(!body.contains("BEGIN") && !body.contains("transaction"));
}

/// Deleting a licence deactivates its assignments (as cancel does: `deactivated_at` is the
/// database's today) and touches no other assignment; a second delete and an unknown id are
/// the 404 they were and write nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_licence_deactivates_its_assignments_and_only_those() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let all_active = "SELECT count(*)::text FROM server_license_assignments \
                      WHERE deactivated_at IS NULL";
    let others_before = scalar(
        &built,
        "SELECT count(*)::text FROM server_license_assignments \
         WHERE license_id <> '{license_id}' AND deactivated_at IS NULL",
    )
    .await;
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id = '{license_id}' AND deactivated_at IS NULL"
        )
        .await,
        "1",
        "the licence is assigned and active"
    );
    let active_before: i64 = scalar(&built, all_active).await.parse().unwrap();

    let deleted = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id = '{license_id}' AND deactivated_at = CURRENT_DATE"
        )
        .await,
        "1",
        "its assignment is deactivated today, as a cancel does"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM licenses \
             WHERE id = '{license_id}' AND deleted_at IS NOT NULL"
        )
        .await,
        "1"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id <> '{license_id}' AND deactivated_at IS NULL"
        )
        .await,
        others_before,
        "no other assignment is touched (the deleted licence of the same server included)"
    );
    assert_eq!(
        scalar(&built, all_active).await.parse::<i64>().unwrap(),
        active_before - 1
    );

    // a second delete and an unknown id: the 404 of the route, nothing written
    let after = issue_state(&built).await;
    for path in [
        LICENSE.to_string(),
        "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead".to_string(),
    ] {
        let refused = call(&built, Some(Who::Admin), "DELETE", &path, None).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x00080032")),
            "{path}: {}",
            refused.text()
        );
        assert_eq!(issue_state(&built).await, after, "{path}: nothing written");
    }
}

/// Failure injection: a trigger raises when an assignment row is updated (the deactivation, the
/// second step of the statement). The answer is the 500 and NOTHING is left of the delete: the
/// licence is not deleted and its assignment is still active. With the trigger gone the same
/// call works, so the trigger was the only cause.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_deactivation_leaves_the_licence_not_deleted() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let state = "SELECT (SELECT count(*) FROM licenses WHERE id = '{license_id}' \
                                                         AND deleted_at IS NULL)::text \
                 || ' | active ' || (SELECT count(*) FROM server_license_assignments \
                                     WHERE license_id = '{license_id}' \
                                       AND deactivated_at IS NULL)::text";
    assert_eq!(scalar(&built, state).await, "1 | active 1");
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha86-fault")
        .await
        .expect("connect");
    probe
        .batch_execute(
            "CREATE FUNCTION vezha86_fail_deactivation() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted deactivation failure'; END $f$; \
             CREATE TRIGGER vezha86_fail_deactivation BEFORE UPDATE ON server_license_assignments \
             FOR EACH ROW EXECUTE FUNCTION vezha86_fail_deactivation();",
        )
        .await
        .expect("plant the failing deactivation");
    let failed = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        failed.text()
    );
    assert_eq!(code_of(&failed).as_deref(), Some("0x00FF0002"));
    assert!(
        !failed.text().contains("planted"),
        "the database's text is not shown: {}",
        failed.text()
    );
    assert_eq!(
        scalar(&built, state).await,
        "1 | active 1",
        "the licence is not deleted when its assignment could not be deactivated"
    );
    probe
        .batch_execute("DROP TRIGGER vezha86_fail_deactivation ON server_license_assignments;")
        .await
        .expect("remove the trigger");
    let ok = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(ok.status, StatusCode::NO_CONTENT, "{}", ok.text());
    assert_eq!(scalar(&built, state).await, "0 | active 0");
}

/// The server's effective level (the resolver of the agent handshake, the one GET server
/// shows) is not changed by the new deactivation: the resolver already ignored a deleted
/// licence. (1) A deleted licence that is not the winner: the level before and after the
/// delete is the same. (2) The winner: the level after the delete is the level the server had
/// when the licence was deleted and its assignment left active (the old state, put back by
/// hand), and it is the level of the other licences only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_licence_does_not_change_the_effective_level_of_its_server() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let web = built.fixture.as_ref().unwrap().id("server_id");
    let probe = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha86-level")
        .await
        .unwrap();
    let level_of = || {
        let probe = &probe;
        async move {
            crate::grpc_modes::load_licence_of_server(probe, web)
                .await
                .expect("load the licence of the server")
                .licence
                .map(|l| l.level)
        }
    };
    use crate::licence_resolver::Level;
    assert_eq!(level_of().await, Some(Level::Total));

    // (1) a lower licence is assigned and then deleted: Total keeps winning, before and after
    exec_sql(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                               created_by_user_id) VALUES \
           ('00000086-0000-4000-8000-000000000001', '{owner_user_id}', 'Level360', '2020-01-01', \
            12, '2099-12-31', '{platform_admin_user_id}'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) VALUES \
           (gen_random_uuid(), '{server_id}', '00000086-0000-4000-8000-000000000001', \
            '2021-06-01');",
    )
    .await;
    let before = level_of().await;
    assert_eq!(before, Some(Level::Total));
    let lower = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        "/api/platform-admin/licenses/00000086-0000-4000-8000-000000000001",
        None,
    )
    .await;
    assert_eq!(lower.status, StatusCode::NO_CONTENT, "{}", lower.text());
    assert_eq!(
        level_of().await,
        before,
        "the level is the same after the delete"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM server_license_assignments \
             WHERE license_id = '00000086-0000-4000-8000-000000000001' \
               AND deactivated_at IS NOT NULL"
        )
        .await,
        "1"
    );

    // (2) the winner is deleted: the level is what the old state (assignment left active) gave
    let deleted = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let after = level_of().await;
    exec_sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = NULL \
         WHERE license_id = '{license_id}'",
    )
    .await;
    assert_eq!(
        level_of().await,
        after,
        "the deactivation changes nothing the resolver saw: it ignored the deleted licence already"
    );
    assert_eq!(after, None, "web-01 holds no other licence in force");
}

/// Pausing: a cancelled licence is refused with the 409 `0x00080095` and nothing is written;
/// an unknown and a deleted licence stay the 404, an already paused one stays the 404
/// `0x0008002E` that leaves the first pause (time and reason) alone; a plain licence is paused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cancelled_licence_cannot_be_paused_and_the_other_answers_are_unchanged() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let pause = |id: &'static str| {
        let built = &built;
        async move {
            call(
                built,
                Some(Who::Admin),
                "PUT",
                &format!("/api/platform-admin/licenses/{{{id}}}/pause"),
                Some(PAUSE_LICENSE_BODY),
            )
            .await
        }
    };
    let rows = "SELECT string_agg(coalesce(paused_at::text, '-') || '/' \
                || coalesce(pause_reason, '-'), ',' ORDER BY id) FROM licenses";
    let before = scalar(&built, rows).await;

    let cancelled = pause("cancelled_license_id").await;
    assert_eq!(
        (cancelled.status, code_of(&cancelled).as_deref()),
        (StatusCode::CONFLICT, Some("0x00080095")),
        "{}",
        cancelled.text()
    );
    assert_eq!(
        cancelled.json()["error"],
        "license is cancelled and cannot be paused"
    );
    assert_eq!(scalar(&built, rows).await, before, "nothing written");

    for id in ["deleted_license_id", "paused_license_id"] {
        let refused = pause(id).await;
        assert_eq!(
            (refused.status, code_of(&refused).as_deref()),
            (StatusCode::NOT_FOUND, Some("0x0008002E")),
            "{id}: {}",
            refused.text()
        );
        assert_eq!(scalar(&built, rows).await, before, "{id}: nothing written");
    }
    let unknown = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/licenses/00000000-0000-4000-8000-00000000dead/pause",
        Some(PAUSE_LICENSE_BODY),
    )
    .await;
    assert_eq!(
        (unknown.status, code_of(&unknown).as_deref()),
        (StatusCode::NOT_FOUND, Some("0x0008002E"))
    );

    // a licence that is both paused and cancelled (a row an earlier version could produce)
    // is still a cancelled one
    exec_sql(
        &built,
        "UPDATE licenses SET paused_at = NOW(), pause_reason = 'x' \
         WHERE id = '{cancelled_license_id}'",
    )
    .await;
    let both = pause("cancelled_license_id").await;
    assert_eq!(
        (both.status, code_of(&both).as_deref()),
        (StatusCode::CONFLICT, Some("0x00080095"))
    );

    // a licence that is none of these is paused, as before
    let ok = pause("spare_license_id").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["pauseReason"], "invoice overdue");
}

/// `activeLicenseCount` of the platform-admin cluster list counts only the licences IN FORCE
/// (the resolver's predicate without its dates): the owner holds two active, one paused, one
/// cancelled and one deleted licence, and every cluster of the owner shows 2, with and without
/// the `ownerId` filter. Pausing and cancelling more lowers it, un-pausing raises it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_list_counts_only_the_licences_in_force() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let owner = built
        .fixture
        .as_ref()
        .unwrap()
        .id("owner_user_id")
        .to_string();
    let seeded = scalar(
        &built,
        "SELECT count(*)::text || ' rows, ' \
         || (count(*) FILTER (WHERE paused_at IS NOT NULL AND deleted_at IS NULL))::text \
         || ' paused, ' \
         || (count(*) FILTER (WHERE cancelled_at IS NOT NULL))::text || ' cancelled, ' \
         || (count(*) FILTER (WHERE deleted_at IS NOT NULL))::text || ' deleted, ' \
         || (count(*) FILTER (WHERE is_active AND paused_at IS NULL AND cancelled_at IS NULL \
                              AND deleted_at IS NULL))::text || ' in force' \
         FROM licenses WHERE customer_id = '{owner_user_id}'",
    )
    .await;
    assert_eq!(
        seeded,
        "5 rows, 1 paused, 1 cancelled, 1 deleted, 2 in force"
    );

    let counts = |path: String| {
        let built = &built;
        let owner = owner.clone();
        async move {
            let list = call(built, Some(Who::Admin), "GET", &path, None).await;
            assert_eq!(list.status, StatusCode::OK, "{}", list.text());
            let counts: Vec<i64> = list
                .json()
                .as_array()
                .expect("an array")
                .iter()
                .filter(|c| c["ownerId"] == owner.as_str())
                .map(|c| c["activeLicenseCount"].as_i64().expect("a count"))
                .collect();
            assert!(!counts.is_empty(), "the owner has clusters");
            counts
        }
    };
    let filtered = format!("{CLUSTERS}?ownerId={owner}");
    for path in [CLUSTERS.to_string(), filtered.clone()] {
        let shown = counts(path.clone()).await;
        assert!(shown.iter().all(|n| *n == 2), "{path}: {shown:?}");
    }
    exec_sql(
        &built,
        "UPDATE licenses SET paused_at = NOW() WHERE id = '{license_id}'",
    )
    .await;
    assert!(counts(filtered.clone()).await.iter().all(|n| *n == 1));
    exec_sql(
        &built,
        "UPDATE licenses SET cancelled_at = NOW(), is_active = false \
         WHERE id = '{spare_license_id}'",
    )
    .await;
    assert!(counts(filtered.clone()).await.iter().all(|n| *n == 0));
    exec_sql(
        &built,
        "UPDATE licenses SET paused_at = NULL WHERE id = '{license_id}'",
    )
    .await;
    assert!(counts(CLUSTERS.to_string()).await.iter().all(|n| *n == 1));
    // a deleted one drops out of the count as well
    exec_sql(
        &built,
        "UPDATE licenses SET deleted_at = NOW() WHERE id = '{license_id}'",
    )
    .await;
    assert!(counts(CLUSTERS.to_string()).await.iter().all(|n| *n == 0));
}

/// VEZHA-86 QA: a licence assigned to several servers of several clusters, with one assignment
/// that is still pending (future activation) and one that was deactivated long ago: the delete
/// deactivates every assignment of the licence that was not deactivated (today, as a cancel
/// does), leaves the date of the one deactivated earlier alone, and touches no assignment of any
/// other licence (the same servers' other assignments included).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn deleting_a_licence_assigned_to_several_servers_deactivates_them_all_and_keeps_old_dates() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    const L: &str = "00000086-0000-4000-8000-0000000000a1";
    exec_sql(
        &built,
        "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, \
                               created_by_user_id) VALUES \
           ('00000086-0000-4000-8000-0000000000a1', '{owner_user_id}', 'Level360', '2020-01-01', \
            12, '2099-12-31', '{platform_admin_user_id}'); \
         INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, \
                                                 deactivated_at) VALUES \
           (gen_random_uuid(), '{server_id}', '00000086-0000-4000-8000-0000000000a1', \
            '2021-01-01', NULL), \
           (gen_random_uuid(), '{db_server_id}', '00000086-0000-4000-8000-0000000000a1', \
            '2099-01-01', NULL), \
           (gen_random_uuid(), '{pending_server_id}', '00000086-0000-4000-8000-0000000000a1', \
            '2021-01-01', NULL), \
           (gen_random_uuid(), '{other_server_id}', '00000086-0000-4000-8000-0000000000a1', \
            '2020-06-01', '2021-02-03');",
    )
    .await;
    let mine = format!(
        "SELECT string_agg(server_id::text || '=' || coalesce(deactivated_at::text, '-'), ',' \
                          ORDER BY server_id) FROM server_license_assignments \
         WHERE license_id = '{L}'"
    );
    let others = "SELECT coalesce(string_agg(id::text || '=' || server_id::text || '=' \
                  || coalesce(deactivated_at::text, '-'), ',' ORDER BY id), '') \
                  FROM server_license_assignments \
                  WHERE license_id <> '00000086-0000-4000-8000-0000000000a1'";
    let clusters = scalar(
        &built,
        &format!(
            "SELECT count(DISTINCT s.cluster_id)::text FROM server_license_assignments sla \
             JOIN servers s ON s.id = sla.server_id WHERE sla.license_id = '{L}'"
        ),
    )
    .await;
    assert!(
        clusters.parse::<i64>().unwrap() >= 2,
        "the licence is assigned in several clusters: {clusters}"
    );
    let others_before = scalar(&built, others).await;

    let deleted = call(
        &built,
        Some(Who::Admin),
        "DELETE",
        &format!("/api/platform-admin/licenses/{L}"),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    assert_eq!(
        scalar(&built, others).await,
        others_before,
        "no other assignment touched"
    );
    let after = scalar(&built, &mine).await;
    let today = scalar(&built, "SELECT CURRENT_DATE::text").await;
    let cells: Vec<&str> = after.split(',').collect();
    assert_eq!(cells.len(), 4, "{after}");
    assert_eq!(
        cells
            .iter()
            .filter(|c| c.ends_with(&format!("={today}")))
            .count(),
        3,
        "the active and the pending assignments of the licence are deactivated today: {after}"
    );
    assert_eq!(
        cells.iter().filter(|c| c.ends_with("=2021-02-03")).count(),
        1,
        "the date of an earlier deactivation is kept: {after}"
    );
    assert_eq!(
        scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM licenses WHERE id = '{L}' AND deleted_at IS NOT NULL"
            )
        )
        .await,
        "1"
    );
}

/// VEZHA-86 QA: the race the one-statement guard is for. A pause is held at the licence row's
/// lock while another session commits a cancellation; the held pause re-evaluates its WHERE
/// against the committed row, matches nothing and answers the 409 (not a 404, not a 200), and
/// writes no pause. A pause that checked first and wrote after would pause the cancelled licence.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_pause_held_at_the_row_lock_while_the_licence_is_cancelled_answers_409_and_pauses_nothing()
 {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let licence = built.fixture.as_ref().unwrap().id("spare_license_id");
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let rival = connect_postgres(&url, "admin-suite-rival-86")
        .await
        .unwrap();
    let watcher = connect_postgres(&url, "admin-suite-watcher-86")
        .await
        .unwrap();
    rival
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM licenses WHERE id = '{licence}' FOR UPDATE;"
        ))
        .await
        .unwrap();
    let pause = call(
        &built,
        Some(Who::Admin),
        "PUT",
        "/api/platform-admin/licenses/{spare_license_id}/pause",
        Some(PAUSE_LICENSE_BODY),
    );
    let rival_commits = async {
        let waited =
            wait_for_a_queued_statement(&watcher, "UPDATE licenses SET paused_at = NOW()").await;
        // always release the lock, so that a failed wait cannot hang the pause
        rival
            .batch_execute(&format!(
                "UPDATE licenses SET cancelled_at = NOW(), cancel_reason = 'rival', \
                     is_active = false WHERE id = '{licence}'; COMMIT;"
            ))
            .await
            .unwrap();
        assert!(
            waited.is_ok(),
            "the pause's UPDATE never queued behind the row lock, {}",
            waited.unwrap_err()
        );
    };
    let (answer, ()) = tokio::join!(pause, rival_commits);
    assert_eq!(
        (answer.status, code_of(&answer).as_deref()),
        (StatusCode::CONFLICT, Some("0x00080095")),
        "{}",
        answer.text()
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT (paused_at IS NULL)::text || ' ' || (cancelled_at IS NOT NULL)::text \
             FROM licenses WHERE id = '{spare_license_id}'"
        )
        .await,
        "true true",
        "cancelled and not paused"
    );
}

/// VEZHA-86 QA: the `cancelled_at IS NULL` clause of the count is not hidden by `is_active`: a
/// licence cancelled by an older version (or by hand) with `is_active` still true is not counted,
/// with and without the `ownerId` filter; and an expired licence that is still `is_active` IS
/// counted (the count looks at no dates, as before; the entitlement check does, see TESTING.md).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_cluster_count_does_not_rely_on_is_active_for_cancelled_licences() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let owner = built
        .fixture
        .as_ref()
        .unwrap()
        .id("owner_user_id")
        .to_string();
    let counts = |path: String| {
        let built = &built;
        let owner = owner.clone();
        async move {
            let list = call(built, Some(Who::Admin), "GET", &path, None).await;
            assert_eq!(list.status, StatusCode::OK, "{}", list.text());
            list.json()
                .as_array()
                .expect("an array")
                .iter()
                .filter(|c| c["ownerId"] == owner.as_str())
                .map(|c| c["activeLicenseCount"].as_i64().expect("a count"))
                .collect::<Vec<i64>>()
        }
    };
    let filtered = format!("{CLUSTERS}?ownerId={owner}");
    for path in [CLUSTERS.to_string(), filtered.clone()] {
        assert!(counts(path).await.iter().all(|n| *n == 2));
    }
    exec_sql(
        &built,
        "UPDATE licenses SET cancelled_at = NOW(), cancel_reason = 'by hand' \
         WHERE id = '{spare_license_id}'",
    )
    .await;
    for path in [CLUSTERS.to_string(), filtered.clone()] {
        let shown = counts(path.clone()).await;
        assert!(shown.iter().all(|n| *n == 1), "{path}: {shown:?}");
    }
    exec_sql(
        &built,
        "UPDATE licenses SET start_date = '2000-01-01', end_date = '2000-12-31' \
         WHERE id = '{license_id}'",
    )
    .await;
    assert!(
        counts(filtered).await.iter().all(|n| *n == 1),
        "an expired but is_active licence is still counted: the count reads no dates"
    );
}

/// VEZHA-86 QA: through the HTTP views, not only the loader: after the delete of the licence a
/// server held, the effective level of GET server (owner view and platform-admin view) and the
/// active licence of the platform-admin server list are what they are when the assignment is
/// put back to active by hand (the old state): the deactivation changed nothing they show.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_server_views_do_not_change_with_the_deactivation_the_delete_adds() {
    assert_clean_environment();
    let built = build_database_app(&SUITE, Env::Plain, &TestDirs::create()).await;
    let views = || {
        let built = &built;
        async move {
            let mut seen = Vec::new();
            for who in [Who::Owner, Who::Admin] {
                let one = call(
                    built,
                    Some(who),
                    "GET",
                    "/api/clusters/{cluster_id}/servers/{server_id}",
                    None,
                )
                .await;
                assert_eq!(one.status, StatusCode::OK, "{}", one.text());
                seen.push(one.json()["effectiveLicenseLevel"].to_string());
            }
            let list = call(built, Some(Who::Admin), "GET", SERVERS, None).await;
            assert_eq!(list.status, StatusCode::OK, "{}", list.text());
            seen.push(
                list.json()
                    .as_array()
                    .expect("an array")
                    .iter()
                    .map(|s| {
                        format!(
                            "{}:{}:{}",
                            s["name"], s["activeLicenseId"], s["activeLicenseLevel"]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(","),
            );
            seen
        }
    };
    let before = views().await;
    assert!(before[0].contains("Total"), "{before:?}");
    let deleted = call(&built, Some(Who::Admin), "DELETE", LICENSE, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let after = views().await;
    exec_sql(
        &built,
        "UPDATE server_license_assignments SET deactivated_at = NULL \
         WHERE license_id = '{license_id}'",
    )
    .await;
    assert_eq!(
        views().await,
        after,
        "re-activating the assignment of the deleted licence changes no view"
    );
    assert_ne!(
        before, after,
        "the delete itself did end the entitlement, as it always did"
    );
    assert!(after[0].contains("null"), "{after:?}");
}
