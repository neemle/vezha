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

// ---------------------------------------------------------------------------------------------
// 0x0003: servers
// ---------------------------------------------------------------------------------------------

/// 404: the server (or the server under the path's cluster) does not exist. (`0x00030025`, the
/// same answer from the in-memory store, went with the store, VEZHA-33 F2.)
pub(crate) const ERR_SERVER_NOT_FOUND: u64 = 0x00030024;
/// 500: a membership lookup failed with a statement that is not the pool's 503 (VEZHA-125; VEZHA-35 PG2c-1b: every gate, not the watchdog alone).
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
/// 400: an alert group created or renamed with a name of more than 200 characters (AUDIT-3; `alert_eval::group_name`), or with one Postgres
/// cannot store (a NUL, AUDIT-4: the same validation answer, a text of its own; no second code).
pub(crate) const ERR_GROUP_NAME_INVALID: u64 = 0x00050028;
/// 403: an alert group delete by a caller below the required cluster role.
pub(crate) const ERR_GROUP_DELETE_DENIED: u64 = 0x0005001E;
/// 403: a favourite delete by a caller below the required cluster role.
pub(crate) const ERR_FAVORITE_DELETE_DENIED: u64 = 0x000F0009;

// ---------------------------------------------------------------------------------------------
// 0x0008: platform administration (VEZHA-80, 88)
// ---------------------------------------------------------------------------------------------

/// 404: the platform-admin role change names a user that does not exist (database store).
pub(crate) const ERR_ROLE_CHANGE_USER_NOT_FOUND: u64 = 0x0008001E;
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
// 0x0010: MCP access to managed servers (VEZHA-25 A3). Each refusal of a call has its own code and
// its own stable reason word (`mcp::authz::Denial::reason`); the HTTP answers of the REST admin
// routes and of `/mcp` use these numbers, and the JSON-RPC layer of A5 carries the reason word.
// ---------------------------------------------------------------------------------------------

/// 404: MCP is not enabled on this deployment (`MCP_ENABLED` unset or false): the admin routes say
/// so to a signed-in caller; `POST /mcp` itself answers a bare 404 like an unknown path.
pub(crate) const ERR_MCP_DISABLED: u64 = 0x0010000F;
/// 401: the credential of `/mcp` is missing, malformed or unknown (one answer for all three).
pub(crate) const ERR_MCP_INVALID_TOKEN: u64 = 0x00100001;
/// 401: the token's `expires_at` has passed.
pub(crate) const ERR_MCP_TOKEN_EXPIRED: u64 = 0x00100002;
/// 401: the token was revoked (by a person, by `revoke-all`, or because its minting user was removed
/// from the cluster or had his role changed).
pub(crate) const ERR_MCP_TOKEN_REVOKED: u64 = 0x00100003;
/// 403: the minting user is blocked, deleted, platform-paused or gone.
pub(crate) const ERR_MCP_USER_INACTIVE: u64 = 0x00100004;
/// 403: the minting user holds no EXPLICIT role in the token's cluster (a platform admin without a
/// member row and a legacy grant holder are not members here, decision Q3).
pub(crate) const ERR_MCP_NOT_A_MEMBER: u64 = 0x00100005;
/// 403: the minting user's CURRENT role is below what the tool needs.
pub(crate) const ERR_MCP_ROLE_TOO_LOW: u64 = 0x00100006;
/// 404: no such server in the token's cluster (a server of another cluster answers the same).
pub(crate) const ERR_MCP_SERVER_NOT_FOUND: u64 = 0x00100007;
/// 403: the token has no grant on the server, or a grant below the tool's level.
pub(crate) const ERR_MCP_NOT_GRANTED: u64 = 0x00100008;
/// 403: the grant is marked `requires_approval` (reserved for the exec wave; refused until it exists).
pub(crate) const ERR_MCP_APPROVAL_REQUIRED: u64 = 0x00100009;
/// 403: the server's MCP mode is `off`.
pub(crate) const ERR_MCP_MODE_OFF: u64 = 0x0010000A;
/// 403: the server's MCP mode is below the tool's level.
pub(crate) const ERR_MCP_MODE_TOO_LOW: u64 = 0x0010000B;
/// 403: the time box of mode `full` has ended (the server is back to `read`).
pub(crate) const ERR_MCP_FULL_EXPIRED: u64 = 0x0010000C;
/// 403: the platform paused the server.
pub(crate) const ERR_MCP_SERVER_PAUSED: u64 = 0x0010000D;
/// 403: the server has no identity secret (it is admitted on its id alone), decision Q5.
pub(crate) const ERR_MCP_IDENTITY_MISSING: u64 = 0x0010000E;
/// 409: the agent did not advertise the capability the tool needs (an old agent answers nothing).
pub(crate) const ERR_MCP_AGENT_INCAPABLE: u64 = 0x00100010;
/// 403: the server's effective licence is below level 720 (BR-004), decision Q4.
pub(crate) const ERR_MCP_LICENCE_INSUFFICIENT: u64 = 0x00100011;
/// 503: the licence could not be read; MCP fails closed.
pub(crate) const ERR_MCP_LICENCE_UNAVAILABLE: u64 = 0x00100012;
/// 429: the token's rate limit, or the global brake on credentials that are not tokens.
pub(crate) const ERR_MCP_RATE_LIMITED: u64 = 0x00100013;
/// 503: the database could not answer; nothing was decided and nothing is performed.
pub(crate) const ERR_MCP_UNAVAILABLE: u64 = 0x00100014;
/// 503: the audit row of a call could not be written, so the call was NOT performed (fail closed).
pub(crate) const ERR_MCP_AUDIT_UNAVAILABLE: u64 = 0x00100015;
// 0x00100016 was `ERR_MCP_NOT_IMPLEMENTED` (the 501 of the `/mcp` stub of slice A3). The stub is gone since A5; the number
// is RETIRED and is not given to another meaning.
// A5 takes its codes from 0x00100050 up, so that A4 (which continues at 0x00100017) cannot collide with them.
/// 429: the cluster made its ceiling of MCP tool calls for the UTC day (`MCP_DAILY_CALLS_PER_CLUSTER`); the
/// `Retry-After` is the time to the end of the day (VEZHA-25 A5, TL-A3-02).
pub(crate) const ERR_MCP_DAILY_LIMIT: u64 = 0x00100050;

// The administration routes (VEZHA-25 A4). Three of them are ROLE refusals built through `refuse_role`
// (and listed in `role_refusal_log_tests::ROLE_SITES`); the rest are answers about the request.
/// 403 (role): the caller's cluster role is below Admin (an outsider of the cluster too): the list, the
/// revoke, the settings read, the mode `off` and the probe need Admin or Owner (a platform admin and a
/// legacy grant holder rank Owner here, decision Q3).
pub(crate) const ERR_MCP_ADMIN_ROLE_REQUIRED: u64 = 0x00100017;
/// 403 (role): minting a token, enabling a mode or editing the roots needs an EXPLICIT Admin or Owner
/// membership of the cluster; a platform admin or a legacy grant holder who is not a member has none
/// (decision Q3).
pub(crate) const ERR_MCP_GRANT_NEEDS_MEMBERSHIP: u64 = 0x00100018;
/// 403 (role): mode `full` needs the EXPLICIT cluster Owner (an Admin may set `read` and `off`).
pub(crate) const ERR_MCP_FULL_NEEDS_OWNER: u64 = 0x00100019;
/// 404: no such token in this cluster (a token of another cluster answers the same).
pub(crate) const ERR_MCP_TOKEN_NOT_FOUND: u64 = 0x0010001A;
/// 409: the cluster already has 20 active tokens; revoke one first.
pub(crate) const ERR_MCP_TOKEN_LIMIT: u64 = 0x0010001B;
/// 400: mode `full` needs the typed name of the server (`confirmServerName`), and it did not match.
pub(crate) const ERR_MCP_CONFIRMATION_REQUIRED: u64 = 0x0010001C;
/// 400: the token name is empty, over 64 characters or has a control or invisible character.
pub(crate) const ERR_MCP_INVALID_NAME: u64 = 0x0010001D;
/// 400: the lifetime is not a whole number of seconds between 60 and 30 days.
pub(crate) const ERR_MCP_INVALID_EXPIRY: u64 = 0x0010001E;
/// 400: a root is not an absolute path (no `..`, no NUL or control character, at most 4096 bytes), or
/// there are more than 64.
pub(crate) const ERR_MCP_INVALID_ROOTS: u64 = 0x0010001F;
/// 400: the mode is not `off`, `read` or `full`.
pub(crate) const ERR_MCP_INVALID_MODE: u64 = 0x00100020;
/// 400: the level is not `read` (no other level can be granted in this release).
pub(crate) const ERR_MCP_INVALID_LEVEL: u64 = 0x00100021;
/// 400: the list of servers of a grant is empty, too long, repeats or holds a text that is no id.
pub(crate) const ERR_MCP_INVALID_SERVERS: u64 = 0x00100022;
/// 400: the time box of mode `full` is not a whole number of minutes from 1 to 480, or it came with a
/// mode that has none.
pub(crate) const ERR_MCP_INVALID_FULL_WINDOW: u64 = 0x00100023;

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

// ---------------------------------------------------------------------------------------------
// 0x0011: the notification channels of a cluster (VEZHA-208 S7b-2, `http/notification_channels.rs`)
// ---------------------------------------------------------------------------------------------

/// 404: the cluster of the path does not exist (the same answer for every route of the family).
pub(crate) const ERR_CHANNEL_CLUSTER_NOT_FOUND: u64 = 0x00110001;
/// 403: a caller below Manager (a Viewer, an outsider): the one answer, logged as a role refusal.
pub(crate) const ERR_CHANNEL_ROLE_DENIED: u64 = 0x00110002;
/// 400 / 413 / 415: the request body is not usable (not JSON, not an object, too large, a field of the wrong type, an unknown field, a
/// bad query); the text names the field and never a value.
pub(crate) const ERR_CHANNEL_BODY: u64 = 0x00110003;
/// 400: the kind is not one the server has.
pub(crate) const ERR_CHANNEL_UNKNOWN_KIND: u64 = 0x00110010;
/// 400: the channel is not acceptable (the text names the field, never a value).
pub(crate) const ERR_CHANNEL_INVALID: u64 = 0x00110011;
/// 404: no such channel in this cluster (another cluster's channel, a legacy personal one and an unknown id answer alike).
pub(crate) const ERR_CHANNEL_NOT_FOUND: u64 = 0x00110012;
/// 409: the channel changed since the caller read it (the text says the version it is at).
pub(crate) const ERR_CHANNEL_VERSION_CONFLICT: u64 = 0x00110013;
/// 409: the cluster has the most channels it may have (50).
pub(crate) const ERR_CHANNEL_LIMIT_REACHED: u64 = 0x00110014;
/// 429: too many test sends for the channel (5 a minute) or the cluster (20 a minute); `Retry-After` says when.
pub(crate) const ERR_CHANNEL_TEST_RATE_LIMITED: u64 = 0x00110015;
/// 403: a caller who is neither the creator of the channel nor an Admin or above may not change it (not a role refusal: ownership).
pub(crate) const ERR_CHANNEL_MODIFY_DENIED: u64 = 0x00110016;
/// 503: no secret keys are configured on this server (a channel with a secret field cannot be stored): an operator must configure
/// them, so no `Retry-After`.
pub(crate) const ERR_CHANNEL_SECRETS_NOT_CONFIGURED: u64 = 0x00110017;
/// 409: the stored secrets of the channel cannot be read (a key that is gone, damage): it can be deleted and made again.
pub(crate) const ERR_CHANNEL_SECRETS_UNREADABLE: u64 = 0x00110018;
/// 500: the secret cipher failed.
pub(crate) const ERR_CHANNEL_SECRETS_FAILED: u64 = 0x00110019;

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
