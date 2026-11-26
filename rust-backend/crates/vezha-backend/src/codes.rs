//! Names for the `ApiError` codes that BERSERK run 1 added (VEZHA-55, 70, 75, 76, 81, 84, 88, 91,
//! 105/125, 146, 164, 210), one doc line each, grouped by family. The values are the wire values:
//! a client and the tests see only the number, so renaming a constant here is free and changing
//! a value is a breaking change.
//!
//! This is NOT the registry of every code (the codes written before the run are still literals at
//! their call sites, and the spec has no machine-readable registry: "the next free code of the
//! family" is the convention); it is where the run's codes live so that one site no longer spells
//! the same number as another. The source scans of `main.rs` that read a code at an `ApiError`
//! call (`role_refusal_log_tests`) resolve `codes::NAME` through this file (`code_of`).

// ---------------------------------------------------------------------------------------------
// 0x0001: authentication and the identity provider
// ---------------------------------------------------------------------------------------------

/// A request without a bearer token (401, "missing bearer token").
pub(crate) const ERR_MISSING_BEARER_TOKEN: u64 = 0x00010023;
/// 503: the account's status could not be read (VEZHA-96); fail closed, no cause in the body.
pub(crate) const ERR_ACCOUNT_STATUS_UNAVAILABLE: u64 = 0x00010028;
/// 429: the auth throttle (`login`, `register`, `refresh` and, since VEZHA-64, the three cookie
/// routes) refused the request. Its own code since the VEZHA-64 fix batch (F9): it was
/// `0x00010013`, which is also the 404 "user not found" of `auth_me`'s lookup (stage 3 of run 2
/// had to leave the two sharing it). The 404 keeps the old value; the 429 can now be told apart.
pub(crate) const ERR_AUTH_RATE_LIMITED: u64 = 0x00010036;
/// 401: bad credentials, from the identity provider's refusal or (VEZHA-64) from a profile whose
/// e-mail is not the one the caller named; both answer the same text.
pub(crate) const ERR_INVALID_CREDENTIALS: u64 = 0x00010019;
/// 403: a platform-paused non-admin account on an authenticated request (VEZHA-91).
pub(crate) const ERR_ACCOUNT_PAUSED: u64 = 0x00010029;
/// 500: the identity provider could not be reached to read the platform-admin realm role.
pub(crate) const ERR_IDP_ROLE_LOOKUP_UNAVAILABLE: u64 = 0x00010030;
/// 500: the identity provider answered the platform-admin role lookup with a failure status.
pub(crate) const ERR_IDP_ROLE_LOOKUP_FAILED: u64 = 0x00010031;
/// 500: the identity provider's platform-admin role answer could not be parsed.
pub(crate) const ERR_IDP_ROLE_UNREADABLE: u64 = 0x00010032;
/// 500: the identity provider's platform-admin role has no id.
pub(crate) const ERR_IDP_ROLE_HAS_NO_ID: u64 = 0x00010033;
/// 500: the identity provider could not be reached to grant or revoke the platform-admin role.
pub(crate) const ERR_IDP_ROLE_MAPPING_UNAVAILABLE: u64 = 0x00010034;
/// 500: the identity provider answered the role grant or revoke with a failure status.
pub(crate) const ERR_IDP_ROLE_MAPPING_FAILED: u64 = 0x00010035;
/// 400: `POST /api/auth/register` with a password shorter than 8 characters (the second use of
/// `0x00010012` in `register`, which is also the 403 "self-serve registration is disabled"; it
/// has its own code since the VEZHA-22 fix batch).
pub(crate) const ERR_REGISTER_PASSWORD_TOO_SHORT: u64 = 0x00010037;
/// 429: the per-user (per-address when unauthenticated) limit on state-changing requests
/// (`STATE_CHANGE_RATE_PER_MIN`, VEZHA-22 fix batch); the same envelope as `0x00010036`.
pub(crate) const ERR_STATE_CHANGE_RATE_LIMITED: u64 = 0x00010038;
/// 429: the per-user cap on concurrent WebSocket / SSE sessions (`STREAM_MAX_PER_USER`, VEZHA-22
/// fix batch); the upgrade is refused with the envelope of `0x00010036`.
pub(crate) const ERR_STREAM_LIMIT_REACHED: u64 = 0x00010039;
/// 429: the per-address limit on the unauthenticated agent download
/// (`AGENT_DOWNLOAD_RATE_PER_MIN`, VEZHA-22 fix batch).
pub(crate) const ERR_DOWNLOAD_RATE_LIMITED: u64 = 0x0001003A;
/// 429: the cap on downloads IN FLIGHT of the unauthenticated agent download
/// (`AGENT_DOWNLOAD_MAX_CONCURRENT`, VEZHA-22 TL notes; a per-minute global ceiling in fix batch
/// 2); `Retry-After` says when to try again.
pub(crate) const ERR_DOWNLOAD_CONCURRENCY_LIMITED: u64 = 0x0001003B;

// ---------------------------------------------------------------------------------------------
// 0x0002: clusters
// ---------------------------------------------------------------------------------------------

/// 403: `GET /api/clusters/{id}/my-role` for a caller with no access (database store; VEZHA-81).
pub(crate) const ERR_CLUSTER_ACCESS_DENIED: u64 = 0x00020036;
/// 403: the same refusal answered from the in-memory store.
pub(crate) const ERR_CLUSTER_ACCESS_DENIED_IN_STORE: u64 = 0x00020038;

// ---------------------------------------------------------------------------------------------
// 0x0003: servers
// ---------------------------------------------------------------------------------------------

/// 404: the server (or the server under the path's cluster) does not exist (database store).
pub(crate) const ERR_SERVER_NOT_FOUND: u64 = 0x00030024;
/// 404: the same answer from the in-memory store.
pub(crate) const ERR_SERVER_NOT_FOUND_IN_STORE: u64 = 0x00030025;
/// 500: a membership lookup failed under `LookupFailure::Surface` (VEZHA-125).
pub(crate) const ERR_MEMBERSHIP_LOOKUP_FAILED: u64 = 0x00030026;
/// 501: service start / stop / restart is not implemented by the agent (VEZHA-198); answered at
/// once, after the role and input gates, instead of a 30 s wait and a 504.
pub(crate) const ERR_SERVICE_CONTROL_NOT_IMPLEMENTED: u64 = 0x00030030;

// ---------------------------------------------------------------------------------------------
// 0x0005 / 0x000F: alert rules, groups and favourites (VEZHA-105)
// ---------------------------------------------------------------------------------------------

/// 403: an alert rule update by a caller below the required cluster role.
pub(crate) const ERR_ALERT_RULE_UPDATE_DENIED: u64 = 0x00050006;
/// 403: an alert group update by a caller below the required cluster role.
pub(crate) const ERR_GROUP_UPDATE_DENIED: u64 = 0x0005001B;
/// 403: an alert group delete by a caller below the required cluster role.
pub(crate) const ERR_GROUP_DELETE_DENIED: u64 = 0x0005001E;
/// 403: a favourite delete by a caller below the required cluster role.
pub(crate) const ERR_FAVORITE_DELETE_DENIED: u64 = 0x000F0009;

// ---------------------------------------------------------------------------------------------
// 0x0008: platform administration (VEZHA-80, 88)
// ---------------------------------------------------------------------------------------------

/// 404: the platform-admin role change names a user that does not exist (database store).
pub(crate) const ERR_ROLE_CHANGE_USER_NOT_FOUND: u64 = 0x0008001E;
/// 404: the same answer from the in-memory store.
pub(crate) const ERR_ROLE_CHANGE_USER_NOT_FOUND_IN_STORE: u64 = 0x0008001F;
/// 404: block customer: no such customer (absent, or promoted since).
pub(crate) const ERR_BLOCK_CUSTOMER_NOT_FOUND: u64 = 0x00080022;
/// 404: unblock customer: no such customer.
pub(crate) const ERR_UNBLOCK_CUSTOMER_NOT_FOUND: u64 = 0x00080024;
/// 404: delete customer: no such customer.
pub(crate) const ERR_DELETE_CUSTOMER_NOT_FOUND: u64 = 0x00080027;
/// 403: the target is another platform admin (cannot be blocked, deleted or re-roled; VEZHA-88).
pub(crate) const ERR_PEER_PLATFORM_ADMIN: u64 = 0x00080042;
/// 500: the task that carries a platform-admin role change to its end ended abnormally (VEZHA-84).
pub(crate) const ERR_ROLE_CHANGE_TASK_FAILED: u64 = 0x00080043;
/// 400: the customer list's `from` or `to` is not an RFC 3339 date-time (strict; empty = no filter; VEZHA-193).
pub(crate) const ERR_CUSTOMER_LIST_BOUND_INVALID: u64 = 0x00080096;
/// 400: the admin servers list's `sort` is not customer / cluster / name, or its `order` is not
/// asc / desc (VEZHA-1); the text names the parameter and never echoes the value.
pub(crate) const ERR_ADMIN_SERVER_SORT_INVALID: u64 = 0x00080097;

// ---------------------------------------------------------------------------------------------
// 0x000B: remote-control sessions (VEZHA-146)
// ---------------------------------------------------------------------------------------------

/// 403: the server is paused by the platform; no remote-control session.
pub(crate) const ERR_REMOTE_SESSION_SERVER_PAUSED: u64 = 0x000B000F;
/// 403: no licence in force on the server; no remote-control session.
pub(crate) const ERR_REMOTE_SESSION_NO_LICENCE: u64 = 0x000B0010;
/// 503: the remote-session gate could not read the paused flag or the licence; it fails closed.
pub(crate) const ERR_REMOTE_SESSION_GATE_UNAVAILABLE: u64 = 0x000B0011;

// ---------------------------------------------------------------------------------------------
// 0x000A: Prometheus and /metrics (VEZHA-64)
// ---------------------------------------------------------------------------------------------

/// 401: a Prometheus endpoint (`/metrics`, the per-user exposition) without an `Authorization:
/// Bearer` credential. `/metrics` reads the credential from that header only (VEZHA-64 fix batch,
/// F5): a cookie-only caller gets this answer, as does the gate of `auth_first`.
pub(crate) const ERR_PROMETHEUS_MISSING_BEARER: u64 = 0x000A0001;
/// 403: `GET /metrics` by an authenticated caller who is neither a platform admin nor the static
/// scrape token (the exposition carries global counts).
pub(crate) const ERR_METRICS_ADMIN_ONLY: u64 = 0x000A0004;

// ---------------------------------------------------------------------------------------------
// 0x000D: the way to an agent (VEZHA-151: every transport failure is a 502 or a 504, never a 500)
// ---------------------------------------------------------------------------------------------

/// 502: the command could not be sent to the agent, or the hub dropped the waiter before an
/// answer; also the classifier's `reply_lost` when the text is `COMMAND_WAITER_DROPPED`.
pub(crate) const ERR_AGENT_SEND_FAILED: u64 = 0x000D0008;
/// 502: the NATS relay could not subscribe to its reply inbox.
pub(crate) const ERR_AGENT_RELAY_SUBSCRIBE_FAILED: u64 = 0x000D0009;
/// 502: the NATS relay could not flush the subscription (not reachable with the real client).
pub(crate) const ERR_AGENT_RELAY_FLUSH_FAILED: u64 = 0x000D000A;
/// 502: the NATS relay could not publish the command (also the upgrade's publish since VEZHA-151).
pub(crate) const ERR_AGENT_RELAY_PUBLISH_FAILED: u64 = 0x000D000B;
/// 502: no agent anywhere, neither on this node's hub nor behind NATS ("Agent not connected");
/// the upgrade route answers it too since VEZHA-151.
pub(crate) const ERR_AGENT_NOT_CONNECTED: u64 = 0x000D0011;
/// 502: the hub holds the agent but its stream is closed or stopped reading.
pub(crate) const ERR_AGENT_HUB_NOT_CONNECTED: u64 = 0x000D0012;
/// 504: the 30 s wait for the agent's answer on the local stream ended.
pub(crate) const ERR_AGENT_COMMAND_TIMED_OUT: u64 = 0x000D0013;
/// 502: the relay's reply subscription closed after the publish; the text is `Agent reply lost`
/// (the command may have run, the answer is lost; it said "Agent not connected" before the
/// VEZHA-151 fix batch, which is the 0x000D0011 / 0x000D0012 case).
pub(crate) const ERR_AGENT_RELAY_REPLY_LOST: u64 = 0x000D0014;
/// 504: the 30 s wait for the agent's answer through the relay ended.
pub(crate) const ERR_AGENT_RELAY_TIMED_OUT: u64 = 0x000D0015;
// Retired by VEZHA-151 (no constant: nothing answers them any more, and a number that is not
// answered must not be reused by accident): 0x000D0007 (the upgrade's NATS publish, a 500),
// 0x000D000F (the upgrade's hub send failure, a 502) and 0x000D0010 (the upgrade's "Agent not
// connected", a 502). The upgrade route shares 0x000D000B, the hub error mapping and 0x000D0011.

// ---------------------------------------------------------------------------------------------
// 0x00FF: shared helpers (VEZHA-189)
// ---------------------------------------------------------------------------------------------

/// 400: a path parameter (or a path-extractor rejection, VEZHA-189) is no uuid; the text is
/// `invalid uuid`. Spelled by `parse_uuid` and `ApiPath` alike.
pub(crate) const ERR_INVALID_UUID: u64 = 0x00FF0006;

/// 500: the path extractor of a handler does not fit the route it is mounted on (a bug of ours,
/// never of the caller); fixed text, the rejection is in the log only. A bad id in the path is
/// the existing `0x00FF0006` (`parse_uuid`), not a new code.
pub(crate) const ERR_PATH_EXTRACTOR_MISMATCH: u64 = 0x00FF000E;

// ---------------------------------------------------------------------------------------------
// 0x00FF: request shape (VEZHA-64; renumbered at the stage-1 merge: on the run branch these were
// 0x00FF000E / 0x00FF000F / 0x00FF0010, and 0x00FF000E is VEZHA-189's path-extractor mismatch)
// ---------------------------------------------------------------------------------------------

/// 400: an extractor (body, query or path) refused the request; the framework text is dropped.
pub(crate) const ERR_REQUEST_REJECTED_BAD_REQUEST: u64 = 0x00FF0011;
/// 415: the body's content type is not the one the route reads.
pub(crate) const ERR_REQUEST_REJECTED_MEDIA_TYPE: u64 = 0x00FF0012;
/// 422: the body is well-formed but does not fit the route's shape.
pub(crate) const ERR_REQUEST_REJECTED_UNPROCESSABLE: u64 = 0x00FF0013;

/// The name `codes.rs` gives the code written as `hex` (`"0x00050006"`), when it names it (for the
/// source scans that look for a code at a call that may spell it either way).
#[cfg(test)]
pub(crate) fn name_of(hex: &str) -> Option<String> {
    let suffix = format!(": u64 = {hex};");
    include_str!("codes.rs")
        .lines()
        .find(|line| line.starts_with("pub(crate) const ERR_") && line.ends_with(&suffix))
        .and_then(|line| {
            line.strip_prefix("pub(crate) const ")
                .and_then(|rest| rest.split(':').next())
                .map(str::to_string)
        })
}

/// The value of the constant `name` as `codes.rs` declares it (for the source scans that read
/// `ApiError` calls in `main.rs`: a call that names `codes::NAME` instead of spelling the number).
#[cfg(test)]
pub(crate) fn code_of(name: &str) -> Option<u64> {
    let needle = format!("pub(crate) const {name}: u64 = 0x");
    let source = include_str!("codes.rs");
    let at = source.find(&needle)? + needle.len();
    let digits: String = source[at..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    u64::from_str_radix(&digits, 16).ok()
}
