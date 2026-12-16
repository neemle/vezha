//! gRPC ingress characterization (VEZHA-49): the Enrollment and AgentControl
//! services over loopback with an in-process agent.
//!
//! Pins what the REAL servers (`grpc_modes::run_enrollment_server` and
//! `run_ingress_server`, the ones `MODE=enrollment` and `MODE=ingress` run) answer
//! TODAY. Nothing here says the behaviour is right: what looks wrong is left alone
//! and listed in [`PINNED_QUESTIONABLE`]. No production behaviour changed (one cfg(test) seam in `grpc_modes`); the test
//! support is `fake_agent` (an Enrollment client, a raw `AgentStream` that sends
//! any hello and any bytes, `Ingress::start_with` for a GeoIP reader and a NATS
//! client) and this file.
//!
//! # What is covered (the services are `Enrollment` and `AgentControl`)
//!
//! * Enrollment: `JoinWithOtp`, `ReconnectWithOtp`, `MintCert`; the certificate is
//!   verified against the internal CA (`webpki`: chain, client-auth usage,
//!   validity; the rest of the X.509 structure by a small DER reader here).
//! * AgentControl: `AgentStream`: the hello matrix (a snapshot row per variant),
//!   identity proof, geo blocks over a GeoIP database BUILT BY THE TEST, telemetry
//!   (the hub, NATS, and the metrics database through the real alert evaluator),
//!   commands (success, agent error, the 30 s timeout), tunnel data, the NATS relay,
//!   the 30 s policy refresh, idle and keep-alive behaviour on the paused clock.
//! * The method inventory guard: every `rpc` of the two services in `proto/` is
//!   called on the real servers and is covered by a test or listed in
//!   [`UNCOVERED_BEHAVIOURS`].
//!
//! # How the ingress is protected on the wire (what the code does)
//!
//! `run_ingress_server` is a plain h2c listener: no TLS, no client certificate
//! request, no certificate check (its comment says Traefik terminates TLS). The
//! only identity proof is the HMAC over the hello, mandatory only for a server that
//! has an `identity_secret`; see [`PINNED_QUESTIONABLE`] for what follows.
//!
//! # Snapshots
//!
//! `snapshots/grpc/*.snap`, written by the dedicated tests through `record`, which
//! goes through the runner's `Normalizer` (UUIDs are `<label>` / `<uuid-N>`,
//! timestamps and dates `<ts>` / `<date>`, opaque tokens `<token>`) and
//! `snapshot::verify_snapshot`. Loopback is `<peer>`; dates are shown as an offset
//! from today (`+30d`); certificates and keys are never recorded (only structure:
//! subject, validity in days, usages), and the OTP codes, bootstrap tokens and
//! identity secrets only as shape. Update with `VEZHA_UPDATE_SNAPSHOTS=1`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::datetime::test_support::{hms, hour_utc, unix_of_utc_digits};
use crate::datetime::{self, Day};
use uuid::Uuid;

use super::connect_postgres;
use super::fake_agent::{
    AgentScript, Enrollment, EnrollmentClient, FakeAgent, Inbound, Ingress, IngressOptions,
    OpenStream, Received, default_hello, hello_message, sample_telemetry, sign_hello,
};
use super::http_harness::{TestApp, TestRequest, next_client_ip};
use super::oidc_stub::SeedUser;
use super::pg_test_harness::TestDb;
use super::proto::v1 as grpc;
use super::snapshot::{Normalizer, recorded_names, snapshots_dir, verify_snapshot};
use super::socket_harness::{
    LOADED_STEP, NO_PROGRESS, Observed, PROGRESS_CAP, STEP, join_with_progress, until_progress,
    within,
};

mod agent_frames_tests;
mod berserk_s2g2_tests;
mod enrolment_audit_tests;
mod enrolment_code_flow_tests;
mod geo_fail_closed_tests;
mod geo_refresh_tests;
mod identity_rotation_fix_tests;
mod identity_rotation_qa2_tests;
mod identity_rotation_qa_tests;
mod identity_rotation_tests;
mod ingest_mode_tests;
mod ip_stick_qa_tests;
mod ip_stick_review_tests;
mod ip_stick_tests;
mod message_limits_tests;
mod policy_characterization_tests;
mod policy_refresh_tests;
mod qa_d34d2_lookup_tests;
mod qa_d34d2_trace_tests;
mod qa_eux1_tests;
mod qa_sraw7_agent_xdiff_tests;
mod qa_sraw7_http_xdiff_tests;
mod qa_vezha161;
mod qa_vezha164;
mod sraw7_agent_xdiff_tests;
mod sraw7_http_xdiff_tests;
mod telemetry_ingest_tests;
mod vezha33_d3_qa_tests;

const SUITE: &str = "grpc";

/// Every snapshot this suite writes (the guard compares this with the files).
const SNAPSHOTS: &[&str] = &[
    "enrollment_join_matrix",
    "enrollment_reconnect_matrix",
    "enrollment_mint_matrix",
    "enrollment_mint_renewal_matrix",
    "enrollment_certificate",
    "enrollment_persisted_rows",
    "enrollment_error_oracle",
    "handshake_matrix",
    "handshake_licence_matrix",
    "handshake_identity_matrix",
    "handshake_geo_matrix",
    "handshake_first_message_matrix",
    "handshake_policy_refresh",
    "duplicate_connection",
    "telemetry_acceptance",
    "frames_matrix",
    "command_round_trip",
    "tunnel_data",
    "nats_relay",
    "transport_security",
    "method_inventory",
];

/// Branches that are deliberately NOT characterised, as `(what, why)`.
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "the geo recheck inside the 30 s policy refresh (`run_policy_loop` with a GeoIP reader) and the exact policy refresh period",
        "found by the TL review's mutations (policy loop with its geo reader replaced by None, and the period changed from 30 s to 31 s, both survive): the policy test runs without a GeoIP reader and is silent at 25 s and fired by 35 s, so the period is pinned only between 26 s and 35 s; a follow-up should add a geo-refresh case and a 29 s / +2 s step",
    ),
    (
        "`Enrollment/MintCert`: the `ca_credentials` first-use race between two replicas",
        "needs two processes racing on an empty `ca_credentials` table; by code reading (`ensure_ca_credentials`, `ON CONFLICT DO NOTHING` and a re-select). The 30-minute token expiry IS tested: the lifetime is counted on the DATABASE clock (VEZHA-168), so `a_bootstrap_token_expires_thirty_minutes_after_it_was_issued` moves it with a cfg(test)-only seam that rewrites the stored `expires_at` (`GrpcRuntimeState::age_bootstrap_tokens`)",
    ),
    (
        "the exact edge of the identity proof's +-120 s window (a boundary of one second)",
        "the check compares the agent's timestamp with the server's wall clock in whole seconds (`datetime::unix_now()`), not the tokio clock, so a row at exactly 120 s is decided by which second the call lands in. The test pins the window from both sides at +-115 / 125 s; a window of 119 or 121 s survives it. Making the edge deterministic would need a clock seam in production code",
    ),
    (
        "the method inventory guard's branch for a NEW proto rpc",
        "a new `rpc` in the protos fails the BUILD first (the generated server trait gets a method the service does not implement, E0046), so the guard's new-method assertion is effectively unreachable; what it does check is the table against the tests: every covering test must exist and the table may not name a method the protos lack",
    ),
    (
        "`AgentControl/AgentStream`: the content of the Redis publish of every telemetry sample (`vezha:telemetry:<server>` with a 30 s expiry)",
        "the Redis stub (suite 4) now counts the `SET` commands per key (VEZHA-175: a stream the hub no longer holds must not publish, `an_unevicted_older_stream_neither_overwrites_the_sample_nor_publishes_to_redis_or_nats`) but still stores no value, so the encoded sample and its 30 s expiry are not read back. By code reading (`publish_telemetry_to_redis`); the hub and NATS paths of the same sample ARE recorded",
    ),
    (
        "`AgentControl/AgentStream`: TLS in front of the ingress (Traefik), the real peer address behind it, h2 connection limits and flow-control windows under load",
        "the server is a plain h2c listener in this repository and the proxy is not part of it. What the process itself does with a missing or foreign certificate, a forwarded-certificate header and a TLS hello is recorded in `transport_security`; its 4 / 8 MiB windows and the 15 s / 20 s h2 keep-alive are exercised only through the black-hole proxy test",
    ),
    (
        "`AgentControl/AgentStream`: a message over 4 MiB (tonic's decode limit) and what it does to the other sessions",
        "owned by suite 5, `tunnel_an_oversized_agent_message_tears_the_agent_connection_down` (VEZHA-148): not repeated; `handshake_first_message_matrix` here only records a 5 MiB hello, and the 50 000-metric sample in `frames_matrix` stays under the limit",
    ),
    (
        "`AgentControl/AgentStream`: a reconnecting agent must stay online after its old stream ends",
        "owned by suite 5, `a_reconnecting_agent_stays_online_when_its_old_stream_ends` (VEZHA-153, fixed: the end of a replaced stream no longer removes the newer registration; since VEZHA-175 the replaced stream is also evicted and its loop cancelled): not duplicated; `the_vezha_153_test_of_suite_5_is_still_there` guards that it exists and `duplicate_connection` records everything else about a second stream",
    ),
    (
        "the metrics database as TimescaleDB (`metric_samples` as a hypertable, compression, the 1-minute aggregate)",
        "the metrics database is a plain-Postgres stand-in (VEZHA-31): the evaluator's INSERT is recorded, not the extension's storage behaviour",
    ),
    (
        "OTP timing: whether the comparison of a join or reconnect code can be timed from outside",
        "since VEZHA-165 the comparison is `constant_time_eq` (no exit on the first differing byte) and the plain `==` is gone; that the enrolment path is wired to the helper is pinned by a source check in `enrolment_otp_tests`, but a timing difference could not be observed anyway: it would be far below the noise of the database round trip and the network on a loopback test, so it is not measured",
    ),
    (
        "the ingress behind its real proxy: X-Forwarded-For trust, h2 limits, connection reuse, IPv6 listening",
        "the listener binds one address given by the caller and the tests use IPv4 loopback with no proxy; what Traefik adds, strips or limits is outside the repository's code",
    ),
    (
        "the policy refresh at 30 s as the ONLY enforcement point of a paused / unlicensed / blocked state",
        "the refresh is proved (`handshake_policy_refresh`), and since VEZHA-160 the hub no longer depends on the agent for the ingest mode: it drops the telemetry of a stream whose mode is not Active (`ingest_mode_tests`); what the AGENT does with `ingest_mode = Ignore` (drop its own telemetry, send heartbeats) is the agent's contract, not the backend's",
    ),
    (
        "what the backend does with the content of `UserSessionEvent` and `RemovableStorageEvent` (nothing: no store, no incident)",
        "the ingress reads and COUNTS them (VEZHA-173, `handle_agent_message`); `frames_matrix` records that each one moves its counter and leaves the stream and the hub untouched, which is all there is to observe (see PINNED_QUESTIONABLE)",
    ),
];

/// Pinned behaviour that looks wrong. Each entry names the test or snapshot that
/// proves it, a severity guess and the proof level, and ends with its tracker id.
///
/// The first element lists the proofs, separated by ` / `: tests of this file,
/// snapshot names, or `code reading`. A guard checks that each exists.
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    (
        "a_legacy_server_id_alone_takes_over_the_commands / handshake_matrix",
        "SEVERITY HIGH (narrowed by VEZHA-158 slice A), but only for a server whose `identity_secret` is NULL AND that has been seen before: a legacy server in service. One that was never seen (JoinWithOtp done, MintCert never completed) is refused with the uniform refusal (`a_server_without_a_secret_that_was_never_seen_is_refused_like_a_wrong_proof`); rejecting every NULL-secret hello is slice B (owner-gated, see TESTING.md). A fully enrolled server has a 32-byte secret and a bare UUID is rejected (`a_held_reconnect_otp_takes_over_an_enrolled_server_and_locks_the_real_agent_out` shows both). For a NULL-secret server the Hello is accepted on the server id alone: any client that knows the UUID is admitted, is told the licence level and expiry, the pinned IP and the owner's IP policy, registers in the hub in place of the real agent, and from then on receives every command and every terminal / VNC byte the hub sends for that server (a typed `sudo` password included). Proof: test (the takeover and the keystrokes at the attacker) and snapshot rows (VEZHA-158)",
    ),
    (
        "handshake_identity_matrix",
        "SEVERITY LOW (was MEDIUM; the replay half is fixed by VEZHA-159: a nonce of a verified proof is remembered, a replay is refused, see a_captured_hello_is_refused_after_the_first_connection_ended). What remains: the HMAC covers only server id, session id, nonce and timestamp, so the public IP (which decides the geo check and the recorded last_ip), the version, the hostname and every other field can be changed after signing; with the nonce spent only an on-path attacker who holds the original hello back can use it. Needs an agent and protocol change (a versioned MAC, TESTING.md section Hello replay memory). Proof: snapshot rows (VEZHA-159)",
    ),
    (
        "handshake_matrix / handshake_licence_matrix / handshake_geo_matrix / telemetry_acceptance / handshake_policy_refresh",
        "SEVERITY MEDIUM (was HIGH: VEZHA-160 enforces the INGEST MODE at the hub, see `ingest_mode_tests`: the hub records the mode it tells at the hello and at every 30 s refresh, and while it is not Active the stream's telemetry is neither stored nor published to Redis / NATS, so not written to the metrics database either, and is counted in `vezha_telemetry_ingest_mode_dropped_total{reason}`; heartbeats, events and command results still pass, and the same stream is stored again at the refresh that says Active. What is left is listed here). (a) Admission, registration and commands are NOT gated: a paused, unlicensed, ignored or geo-blocked agent is admitted, registered and still receives commands; only its telemetry is dropped. (b) The OWNER's IP mismatch policy Reject / Ignore (`app_users.ip_mismatch_policy`) is only TOLD to the agent, and RejectionReason IP_MISMATCH_REJECTED is never produced (owner policy semantics, not decided). FLIPPED by VEZHA-1 (an orchestrator default pending the owner's veto, TESTING.md section VEZHA-1): the SERVER's `ip_stick_mode` is read. With it off and a pinned address, a hello and a 30 s refresh from another effective address are told and held to Ignore with IgnoreReason IP_MISMATCH (the licence untouched, `ip_stick_tests`); with it on (the default) the new address is accepted and pinned, which is also the way an admin re-accepts a server that moved (INVALID_CERT was delivered by VEZHA-176 and CLUSTER_DISABLED by VEZHA-163). (c) The enforcement follows the 30 s refresh: a change in the database takes effect on a live stream at its next refresh (up to 30 s), the hello's value before that. (d) The telemetry of a server whose licence expired or that is ignored is no longer stored server-side (BR-013 / BR-014), and the last sample the hub held before the mode changed stays as the server's latest until the stream ends. Proof: snapshots and test (VEZHA-160)",
    ),
    (
        "handshake_geo_matrix / handshake_matrix",
        "SEVERITY LOW (was MEDIUM; fixed by VEZHA-161: the address that geo blocks use is the gRPC peer, or, from a trusted proxy (`TRUSTED_PROXY_CIDRS`), the right-most untrusted `x-forwarded-for` entry, and the agent's own `agent_public_ip` decides nothing; with rules configured a check that cannot be made (no GeoIP database, no address, an address the database does not know, IPv6 against an IPv4 database, unreadable block tables) refuses the hello with the fixed status `[0x000C0019]`, with no rule it admits and needs no database). What remains: (a) block codes are compared as typed (`de` never matches `DE`); (b) `last_ip` still follows the agent's own report (a display value); (c) a LIVE stream whose 30 s refresh cannot decide (the block tables became unreadable) keeps its last mode like every other failed refresh; (d) the per-peer stream limits and the enrolment failure limit still key on `TRUSTED_PROXY_COUNT`, not on `TRUSTED_PROXY_CIDRS`. Proof: snapshot rows (the flipped rows are listed in TESTING.md section VEZHA-161) (VEZHA-161)",
    ),
    (
        "a_customer_gets_one_free_trial_only_whatever_the_joins_and_the_deletions",
        "SEVERITY LOW (was HIGH: VEZHA-164 decided the business rule, an ORCHESTRATOR DEFAULT pending the owner's veto, see TESTING.md). The free 30-day Total trial is minted once per customer (the cluster owner) by the join statement itself (`licenses.is_trial`, NOT EXISTS over the owner's trials, a partial unique index as the race backstop whose loser enrols without a trial): the first join gets it, bound to its one server (the attach route refuses to put a trial on a second server while the first holds it), later joins create the server and no licence, deleting servers or the trial gives no new one, another customer gets its own. What is left: (a) trials minted BEFORE the column existed are not marked (no exact rule tells them from an admin's licence), so a customer with old trials can still get one more; (b) a server that joins after the first has no licence and, since VEZHA-160, no telemetry stored until an admin licenses it; (c) a refused attach of a held trial answers like an unknown licence. Proof: tests (VEZHA-164)",
    ),
    (
        "five_wrong_guesses_lock_a_join_and_a_reconnect_code_and_the_right_code_is_then_refused / the_locked_code_is_refused_exactly_like_a_wrong_an_expired_and_an_unknown_one",
        "SEVERITY MEDIUM (was HIGH: VEZHA-165 limits the guesses per code and compares in constant time; what is left is listed here). A join OTP (and a reconnect OTP) is 6 digits (900 000 values, 10 minutes) and the only other input is the cluster id (a UUID that every cluster member sees in URLs) or the server id. Each stored code now takes FIVE guesses (`ENROLMENT_OTP_MAX_ATTEMPTS`, the number of the channel code of VEZHA-102; the number awaits the owner), then it is locked, the right code included, until a new code is minted; the lock is answered like any wrong code. Left open: (a) the lock is per CODE, not per caller: anyone who knows a cluster or server id can lock the outstanding code with five wrong guesses (a denial of enrolment, no takeover); since VEZHA-230 the lock expires after `ENROLMENT_LOCK_COOLDOWN_SECONDS` (60 s) and one peer is limited to 20 failures per 10 minutes WITHOUT touching the code (`enrolment_lockout_tests`), but an attacker with several addresses can still keep a code locked, and while `TRUSTED_PROXY_COUNT` is unset behind Traefik the peers cannot be told apart and the per-peer limit is skipped; (b) every mint gives a guesser five chances in 900 000 per cooldown, about 50 over its ten minutes with the 60 s cooldown of VEZHA-230 (arithmetic in TESTING.md); (c) the codes are still 6 digits; (d) a legitimate agent that retries after a network error spends attempts; (e) the legitimate user is not told why the right code fails (a distinct answer is an owner decision, it would be an oracle); (f) the lock is only as strong as the share of enrollment replicas on the new build: an old-build replica takes uncounted guesses and accepts the right code on a locked row (`stack/DEPLOY.md`, \"Updating\"). Proof: tests (600 + 300 guesses, 24 in parallel, the mint resets the count) (VEZHA-165)",
    ),
    (
        "enrollment_persisted_rows",
        "SEVERITY LOW (was LOW: VEZHA-167 fixed the rest; what is left is listed here). A successful JoinWithOtp, ReconnectWithOtp and MintCert each write ONE audit_log row (`AgentEnroll`, `AgentReconnect`, `AgentCertMint`: actor type Agent, the server as the actor, its cluster, ids only) in the same statement as the redemption or the store of the secret, and the redemptions also delete the unified `otps` row, so a spent code is gone from both tables (`enrollment_persisted_rows`, tests of `enrolment_audit_tests`). What is left: (a) the agent's CONNECTION (the hello of AgentStream) still writes no row, so a connect and a takeover by a held code are only visible through the `AgentReconnect` row of the reconnect itself; (b) the audit insert is part of the redemption's statement, so an audit table that cannot be written fails the enrolment, the reconnect or the mint (the code is not spent, the secret not stored, the token comes back: the policy of the audit CTEs of the web writes, VEZHA-106), instead of enrolling without a trail. Proof: snapshot (VEZHA-167)",
    ),
    (
        "a_stalled_tunnel_consumer_freezes_only_its_own_agent",
        "SEVERITY LOW (was LOW-MEDIUM: bounded by VEZHA-241, what is left is listed here). A tunnel consumer that stops reading holds its OWN agent's whole inbound loop (telemetry and command results queue behind the tunnel frame that waits for room) for as long as the wait lasts: at most `TUNNEL_SEND_TIMEOUT` (5 s) once its channel is full, then THAT tunnel is closed and the agent goes on (`a_tunnel_consumer_stalled_past_the_bound_is_closed_and_its_agent_carries_on`); a consumer that is slow but reading keeps its tunnel however long a flood lasts. The registry-wide part of the finding (`deliver_tunnel_data` waited for room holding the read lock of the tunnel registry, so a waiting writer froze every other agent's tunnel data and every registration) was fixed by VEZHA-199 QA: the sender is cloned and the lock released first. This test pins the stall SHORTER than the bound (the bound is raised to an hour for it): the agent is held, nothing else is, nothing is cut off. Proof: test (channel capacity 1 stands for a full 2048-slot channel) (VEZHA-171)",
    ),
    (
        "code reading (telemetry_ingest.rs, what the ingress validation leaves)",
        "SEVERITY LOW (was MEDIUM: VEZHA-172 validates telemetry at the ingress, `telemetry_ingest`: a non-finite value is dropped alone, an agent's `license.*` metric is dropped, a repeated or lower sequence number within a stream is dropped, a stream is limited to 5 samples a second with a burst of 30, one sample is capped (10 000 metrics and 900 000 bytes of metric JSON, the last ones cut, the system metrics come first so the web ones go first; 5 000 entries per list, key, label and id lengths, no control character in a metric key) and non-finite numbers are dropped from every list too; what is left is listed here). (a) The sequence rule and the bucket are per stream: an agent that reconnects for every frame starts a fresh expectation and a full bucket each time (the connection side is limited by the handshake and the flap breaker, not here). (b) The bucket is read when the stream's loop reads a frame: when the hub stalls (Redis, NATS) for longer than 30 s, the frames queued meanwhile are read back to back and those over 30 are dropped (they are stale). (c) The NATS subject `vezha.telemetry.accepted` has no authentication (see `nats_relay`): anything that can publish there can still feed the evaluator any other metric, and the evaluator window keys and `metric_samples` rows are not bounded by the ingress for such a publisher; the evaluator itself now removes every `license.*` metric of a message before it adds its own (one stored licence row per sample), so a licence state cannot be forged there. (d) The per-metric windows of the evaluator restart after a gap of the sequence number, so a metric that is dropped from a sample (a NaN) or a sample that is rate limited restarts that metric's window (decided at the TL review: kept, because the evaluator treats ANY gap as a restart on purpose, so a dropped frame behaves like a missed sample; before VEZHA-172 a single NaN lost the whole sample and restarted every window, and only an agent above 5 samples a second, or one sending bad values, is affected; changing the window rule belongs with VEZHA-115). (e) OWNER NOTE: the 900 000 byte budget assumes the NATS `max_payload` of 1 MiB; `stack/stack.yml` does not set it, so a deployment that lowers it loses samples above the new value silently (the publish error is ignored), and a tunnel frame (a VNC JPEG frame of a very large screen) over 1 MiB is also lost silently; neither is limited by this module. Proof: code reading, test (VEZHA-172)",
    ),
    (
        "frames_matrix",
        "SEVERITY LOW (was LOW: VEZHA-173 refreshes `servers.last_seen_at` on accepted telemetry and on heartbeats at most once per 30 s per stream, ends a stream whose message cannot be read with the fixed status `[0x000C0018]`, and counts every frame kind it does not use; what is left is listed here). (a) UserSessionEvent and RemovableStorageEvent are read and COUNTED but not stored or shown: the specification asks for login events and `removable_storage_change` incidents and nothing in the product holds them (no table, route or view, and this ticket adds no migration), so no removable-storage incident can come from an agent through this path. (b) A stream that sends only events, or only telemetry the ingress drops, refreshes nothing. (c) The refresh never reconnects a pool (it uses the connection the pool holds, and is skipped while the pool is cooling down), so after a database restart `last_seen_at` waits for the stream's policy loop (every 30 s) or any other caller to reconnect it. (d) Every stream refreshes on its own clock: N connected agents make about N / 30 statements a second on the one pooled connection. Proof: snapshot (the frames) (VEZHA-173)",
    ),
    (
        "nats_relay",
        "SEVERITY MEDIUM (the part VEZHA-174 left). An AGENT can no longer have a frame published for a session that was not opened for it (the ingress records the sessions of `vezha.tunnel.<server>.to-agent.<session>.start-*` and publishes only those, as `vezha.tunnel-out.<session>.<kind>.<server>`), and the node that holds the browser socket relays only a message that names its session's server. But NATS itself has no authentication: anything that can publish can name any owner, start a session for any server or inject commands, tunnel input and config updates, and a subject without an owner (an older ingress node) is still relayed unless VEZHA_TUNNEL_OUT_REQUIRE_OWNER is set. NATS must be closed to anyone but the backend. Proof: test (VEZHA-210)",
    ),
    (
        "a_second_stream_for_one_server_evicts_the_first / two_live_processes_with_one_server_id_stop_evicting_each_other_after_three_evictions",
        "SEVERITY LOW (the spec rule BR-022 is implemented; what is left). A second stream for a server evicts the first: the old stream gets SessionEvicted and its read loop is cancelled. (1) Two LIVE processes with one server id (a cloned machine, a server without an identity secret) ping-pong because the real agent reconnects 5 s after an eviction and fielded agents cannot be changed, so the hub evicts at most 3 times per 60 s per server (flap breaker) and then keeps today's behaviour: the newer registration owns the entry, the older stream stays connected, is not told, and its telemetry is refused; when the stream that owns the server ends, the hub tells the refused streams to reconnect (SessionEvicted with its own reason, they come back as first registrations: before the VEZHA-175 TL review the server stayed OFFLINE until the survivor's process restarted); no stack of registrations, by design. (2) Eviction is per ingress node: the same server id on two ingress nodes keeps both streams and both publish to Redis and NATS (last write wins). Proof: test (VEZHA-175)",
    ),
    (
        "handshake_matrix / handshake_identity_matrix / handshake_first_message_matrix",
        "SEVERITY LOW (what is left of VEZHA-176; the rest is fixed: an unknown id, a missing, stale, future, malformed or wrong proof all get ONE Welcome, reason INVALID_CERT and one text, with the cause in the server log, and a first message that cannot be decoded gets one fixed text instead of the Debug of the tonic status). What a caller who knows only a server id still learns: `Invalid server_id` (not a UUID) vs the uniform refusal vs an ADMISSION, which is what a server WITHOUT a secret (a legacy one) answers to any hello, so an id that is admitted is a legacy server and is taken over by its id alone (the first row of this list). The legacy admission is the transitional rule of TASK-039-A and is not changed by VEZHA-176. Proof: snapshot rows (VEZHA-176)",
    ),
    (
        "transport_security / code reading (run_ingress_server, ca::mint_agent_cert)",
        "SEVERITY HIGH (a misleading control, tied to VEZHA-158: the committed stack.yml has no client-certificate TLS option for the ingress router, code reading). The agent certificate MintCert issues (30 days, CN and SPIFFE URI of the server, client-auth) is not used by anything in this code: both servers are plain h2c, no client certificate is requested or checked, no forwarded-certificate header is read, and nothing can revoke a certificate (no CRL, deleting the server revokes nothing; the CA is a 10-year key kept in the `ca_credentials` table). Identity rests on the server id and the optional HMAC alone. Proof: test (no TLS, headers ignored), code reading (no revocation) (VEZHA-177)",
    ),
    (
        "enrollment_mint_renewal_matrix / an_acknowledged_rotation_retires_the_old_secret_and_the_new_one_authenticates / enrollment_mint_matrix / code reading (agent/src/grpc/stream.rs try_renew_cert)",
        "SEVERITY LOW (was MEDIUM; FIXED by VEZHA-178 / VEZHA-181, rust-backend/TESTING.md `## VEZHA-178 / VEZHA-181`: a renewal is a MintCert with no token and a proof of the CURRENT identity secret (`enrollment_mint_renewal_matrix`), the agent builds it (`agent/src/grpc/renewal.rs`); what is left: a legacy server WITHOUT a secret cannot renew, its first secret still comes only from an admin reconnect OTP, and nothing checks the certificate until VEZHA-177). WHAT IT WAS: (certificate renewal can never succeed). MintCert accepts only a bootstrap token that an OTP join or reconnect issued and that this process remembers, once. The agent's renewal (`try_renew_cert`, code reading, agent side) builds its token as `<server id>:<random uuid>` and calls MintCert, which refuses every such token (`Unauthenticated [0x000C0004]`, the random-suffix row of the mint matrix): a certificate near its 30-day expiry cannot be renewed and the agent keeps the old one; nothing at the ingress checks the certificate, so it goes unnoticed. Proof: snapshot (the refusal), code reading (the agent's token) (VEZHA-178)",
    ),
    (
        "a_held_reconnect_otp_takes_over_an_enrolled_server_and_locks_the_real_agent_out / five_wrong_guesses_lock_a_join_and_a_reconnect_code_and_the_right_code_is_then_refused",
        "SEVERITY HIGH. A reconnect OTP (6 digits, 10 minutes, five guesses since VEZHA-165) is enough to take over an ALREADY ENROLLED server that has an identity secret: whoever HOLDS a code gets a bootstrap token, MintCert issues a certificate and a NEW identity secret and replaces the stored one, so the real agent's secret stops working (`Identity proof required`) and only the attacker authenticates. The code is not bound to the agent, so reading it off the screen or having it passed on is enough; guessing it (a window of 41 codes around the real one, which opened it before VEZHA-165) is now refused after five guesses. The only input besides the code is the server id. Proof: test (VEZHA-179)",
    ),
    (
        "an_acknowledged_rotation_retires_the_old_secret_and_the_new_one_authenticates / code reading (grpc_modes.rs mint_cert)",
        "SEVERITY LOW (was LOW; FIXED for the RENEWAL by VEZHA-181: the new secret is PENDING until the agent acknowledges it or signs a Hello with it, the old one stays valid, `a_lost_renewal_answer_promotes_nothing_and_the_retry_gets_the_same_pending_secret`; still true for an ENROLMENT mint (a token from an OTP join or an admin reconnect: the secret is current at once, a lost answer there needs a new OTP, as before)). WHAT IT WAS: MintCert writes the new identity secret to `servers.identity_secret` BEFORE the response that carries it is sent: a response lost on the way leaves the agent with its old secret and the server with a new one, so the agent can no longer authenticate until a new reconnect OTP is made, and the bootstrap token that would retry is already consumed. Proof: code reading only (the response cannot be dropped deterministically in process) (VEZHA-181)",
    ),
];

// ---------------------------------------------------------------------------
// The database world
// ---------------------------------------------------------------------------

/// A licence of a test server, in days from today.
#[derive(Clone, Copy)]
struct Lic {
    level: &'static str,
    start: i32,
    end: i32,
    is_active: bool,
    deleted: bool,
    paused: bool,
    activates: i32,
    deactivated: Option<i32>,
}

const OK: Lic = Lic {
    level: "Total",
    start: -30,
    end: 30,
    is_active: true,
    deleted: false,
    paused: false,
    activates: -30,
    deactivated: None,
};

struct Srv {
    name: &'static str,
    cluster: &'static str,
    paused: bool,
    ingest: &'static str,
    pinned: &'static str,
    secret: bool,
    lics: &'static [Lic],
}

const SRV: Srv = Srv {
    name: "",
    cluster: "c_main",
    paused: false,
    ingest: "Active",
    pinned: "",
    secret: false,
    lics: &[OK],
};

/// The identity secret of `s_secret` (a test constant, never recorded).
const SECRET_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

const SERVERS: &[Srv] = &[
    Srv {
        name: "s_total",
        ..SRV
    },
    Srv {
        name: "s_360",
        lics: &[Lic { level: "360", ..OK }],
        ..SRV
    },
    Srv {
        name: "s_720",
        lics: &[Lic { level: "720", ..OK }],
        ..SRV
    },
    Srv {
        name: "s_bogus",
        lics: &[Lic {
            level: "Bogus",
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_nolic",
        lics: &[],
        ..SRV
    },
    Srv {
        name: "s_expired",
        lics: &[Lic {
            start: -60,
            end: -1,
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_ends_today",
        lics: &[Lic { end: 0, ..OK }],
        ..SRV
    },
    Srv {
        name: "s_not_started",
        lics: &[Lic {
            start: 1,
            end: 30,
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_inactive",
        lics: &[Lic {
            is_active: false,
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_lic_deleted",
        lics: &[Lic {
            deleted: true,
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_lic_paused",
        lics: &[Lic { paused: true, ..OK }],
        ..SRV
    },
    Srv {
        name: "s_assign_deactivated",
        lics: &[Lic {
            deactivated: Some(-1),
            ..OK
        }],
        ..SRV
    },
    Srv {
        name: "s_assign_future",
        lics: &[Lic { activates: 5, ..OK }],
        ..SRV
    },
    Srv {
        name: "s_two",
        lics: &[
            Lic {
                activates: -100,
                ..OK
            },
            Lic {
                level: "360",
                activates: -10,
                ..OK
            },
        ],
        ..SRV
    },
    Srv {
        name: "s_two_expired_newer",
        lics: &[
            Lic {
                activates: -100,
                ..OK
            },
            Lic {
                level: "720",
                start: -60,
                end: -1,
                activates: -10,
                ..OK
            },
        ],
        ..SRV
    },
    Srv {
        name: "s_paused",
        paused: true,
        ..SRV
    },
    Srv {
        name: "s_ignore",
        ingest: "Ignore",
        ..SRV
    },
    Srv {
        name: "s_paused_nolic",
        paused: true,
        lics: &[],
        ..SRV
    },
    Srv {
        name: "s_secret",
        secret: true,
        ..SRV
    },
    Srv {
        name: "s_pinned",
        pinned: "203.0.113.50",
        ..SRV
    },
    Srv {
        name: "s_pinned_reject",
        cluster: "c_reject",
        pinned: "203.0.113.50",
        ..SRV
    },
    Srv {
        name: "s_pinned_ignore",
        cluster: "c_ignore",
        pinned: "203.0.113.50",
        ..SRV
    },
    Srv {
        name: "s_blocked_owner",
        cluster: "c_blocked",
        ..SRV
    },
    Srv {
        name: "s_deleted_owner",
        cluster: "c_deleted",
        ..SRV
    },
    Srv {
        name: "s_owner_paused",
        cluster: "c_paused",
        ..SRV
    },
    Srv {
        name: "s_geo",
        cluster: "c_geo",
        ..SRV
    },
    Srv {
        name: "s_secret_pinned",
        cluster: "c_geo",
        secret: true,
        pinned: "203.0.113.77",
        ..SRV
    },
    Srv {
        name: "s_geo2",
        cluster: "c_geo2",
        ..SRV
    },
    Srv {
        name: "s_other",
        cluster: "c_other",
        ..SRV
    },
];

/// `(cluster, owner)` pairs; every owner is a user of the same name pattern.
const CLUSTERS: &[(&str, &str)] = &[
    ("c_main", "owner"),
    ("c_other", "owner"),
    ("c_reject", "owner_reject"),
    ("c_ignore", "owner_ignore"),
    ("c_blocked", "owner_blocked"),
    ("c_deleted", "owner_deleted"),
    ("c_paused", "owner_paused"),
    ("c_geo", "owner_geo"),
    ("c_geo2", "owner_geo2"),
];

struct World {
    app: TestApp,
    db: tokio_postgres::Client,
    ids: Vec<(String, Uuid)>,
    /// The database's `CURRENT_DATE` (the ingress compares licence dates with it).
    today: Day,
}

impl World {
    /// The world with the database's time zone fixed to UTC, whatever the zone of the
    /// server: every licence date of the ingress is the database's (`CURRENT_DATE`, also the
    /// trial licence and the licence-days metric since VEZHA-180), so the behaviour does not
    /// depend on the zone, but the SNAPSHOTS show dates as offsets from the database's today
    /// and one fixed zone keeps a recording the same everywhere. The licence tests that run
    /// in other zones use `create_in_zone` (`LICENCE_ZONES`).
    async fn create() -> World {
        Self::create_in_zone("UTC").await
    }

    async fn create_in_zone(zone: &str) -> World {
        let test_db = TestDb::create().await.expect("create the test database");
        {
            // a database-level setting applies to every NEW session, which includes
            // the ingress's own pool and the probes
            let admin = connect_postgres(test_db.url(), "grpc-ingress-zone")
                .await
                .expect("connect to the test database");
            admin
                .batch_execute(&format!(
                    "ALTER DATABASE \"{}\" SET timezone TO '{zone}'",
                    test_db.name()
                ))
                .await
                .expect("set the database time zone");
        }
        let db = connect_postgres(test_db.url(), "grpc-ingress-world")
            .await
            .expect("connect to the test database");
        let mut ids: Vec<(String, Uuid)> = Vec::new();
        let mut users: Vec<(&str, SeedUser)> = vec![
            ("root", SeedUser::new("root@vezha.test").platform_admin()),
            ("owner", SeedUser::new("owner@vezha.test")),
            ("owner_reject", SeedUser::new("owner-reject@vezha.test")),
            ("owner_ignore", SeedUser::new("owner-ignore@vezha.test")),
            (
                "owner_blocked",
                SeedUser::new("owner-blocked@vezha.test").blocked(),
            ),
            (
                "owner_deleted",
                SeedUser::new("owner-deleted@vezha.test").deleted(),
            ),
            ("owner_paused", SeedUser::new("owner-paused@vezha.test")),
            ("owner_geo", SeedUser::new("owner-geo@vezha.test")),
            ("owner_geo2", SeedUser::new("owner-geo2@vezha.test")),
        ];
        for (name, user) in users.iter_mut() {
            user.insert(&db).await;
            ids.push(((*name).to_string(), user.id));
        }
        for (cluster, _) in CLUSTERS {
            ids.push(((*cluster).to_string(), Uuid::new_v4()));
        }
        for server in SERVERS {
            ids.push((server.name.to_string(), Uuid::new_v4()));
        }
        let id_of = |name: &str| -> Uuid {
            ids.iter()
                .find(|(n, _)| n == name)
                .map(|(_, id)| *id)
                .unwrap_or_else(|| panic!("no id named `{name}`"))
        };
        let mut sql = String::new();
        for (cluster, owner) in CLUSTERS {
            sql.push_str(&format!(
                "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{}', '{}', '{cluster}', 300);",
                id_of(cluster),
                id_of(owner)
            ));
        }
        sql.push_str(&format!(
            "UPDATE app_users SET ip_mismatch_policy = 'Reject' WHERE id = '{}';
             UPDATE app_users SET ip_mismatch_policy = 'Ignore' WHERE id = '{}';
             UPDATE app_users SET platform_paused = TRUE, license_level = 'Bogus' WHERE id = '{}';",
            id_of("owner_reject"),
            id_of("owner_ignore"),
            id_of("owner_paused"),
        ));
        for server in SERVERS {
            let server_id = id_of(server.name);
            let owner = CLUSTERS
                .iter()
                .find(|(c, _)| *c == server.cluster)
                .map(|(_, o)| *o)
                .expect("the cluster of a server");
            let secret = if server.secret {
                format!("decode('{SECRET_HEX}', 'hex')")
            } else {
                "NULL".to_string()
            };
            // VEZHA-158: a server WITHOUT a secret is a legacy server in service (it has been seen
            // before: the only kind a bare id may still open); the never-seen ones are made by the
            // tests of the refusal, from these rows
            let seen = if server.secret {
                "NULL"
            } else {
                "TIMESTAMPTZ '2000-01-01'"
            };
            sql.push_str(&format!(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode, identity_secret, last_seen_at)
                   VALUES ('{server_id}', '{}', '{}', '{}.test', 'linux', '{}', {}, '{}', TRUE, {secret}, {seen});",
                id_of(server.cluster),
                server.name,
                server.name,
                server.pinned,
                server.paused,
                server.ingest,
            ));
            for lic in server.lics {
                let license = Uuid::new_v4();
                let assignment = Uuid::new_v4();
                let deactivated = lic
                    .deactivated
                    .map(|d| format!("CURRENT_DATE + ({d})"))
                    .unwrap_or_else(|| "NULL".to_string());
                sql.push_str(&format!(
                    "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_active, deleted_at, paused_at)
                       VALUES ('{license}', '{}', '{}', CURRENT_DATE + ({}), 1, CURRENT_DATE + ({}), '{}', {}, {}, {});
                     INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at)
                       VALUES ('{assignment}', '{server_id}', '{license}', CURRENT_DATE + ({}), {deactivated});",
                    id_of(owner),
                    lic.level,
                    lic.start,
                    lic.end,
                    id_of("root"),
                    lic.is_active,
                    if lic.deleted { "NOW()" } else { "NULL" },
                    if lic.paused { "NOW()" } else { "NULL" },
                    lic.activates,
                ));
            }
        }
        // VEZHA-161: no geo rule is seeded here (`World::seed_geo_rules` adds them). With a rule
        // configured and no GeoIP database every hello is refused (fail closed), so the matrices
        // that run on an ingress without a database run in a world without rules.
        db.batch_execute(&sql)
            .await
            .expect("seed the ingress world");
        let zone_in_force: String = db
            .query_one("SHOW timezone", &[])
            .await
            .expect("the session time zone")
            .get(0);
        assert_eq!(zone_in_force, zone, "the database zone setting took effect");
        let today: Day = db
            .query_one("SELECT CURRENT_DATE", &[])
            .await
            .expect("the database's date")
            .get(0);
        let app = TestApp::with_database(test_db).await;
        World {
            app,
            db,
            ids,
            today,
        }
    }

    fn id(&self, name: &str) -> Uuid {
        self.ids
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| *id)
            .unwrap_or_else(|| panic!("no id named `{name}`"))
    }

    /// The agent runtime of the app under test (VEZHA-29 S-RAW-7: the policy, the licence and the pin of a hello are the port's now).
    fn runtime(&self) -> &dyn vezha_application::AgentRuntime {
        &*self.app.state.ports.agent_runtime
    }

    /// The normaliser that shows every named id as `<name-with-dashes>`.
    fn norm(&self) -> Normalizer {
        let names: Vec<(String, String)> = self
            .ids
            .iter()
            .map(|(name, id)| (id.to_string(), name.replace('_', "-")))
            .collect();
        Normalizer::with_names(&names)
    }

    async fn count(&self, sql: &str) -> i64 {
        self.db
            .query_one(sql, &[])
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"))
            .get(0)
    }

    async fn text(&self, sql: &str) -> String {
        self.db
            .query_one(sql, &[])
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"))
            .get(0)
    }

    /// The geo rules of the geo tests: an owner's own blocks (`owner_geo`, `owner_geo2`) and the
    /// global ones (only the `Ingress` and `Total` types reach the ingress). Before VEZHA-161
    /// every world carried them; now a world has none until a test asks (see `World::create`).
    async fn seed_geo_rules(&self) {
        self.exec(&format!(
            "INSERT INTO geo_blocks (id, customer_id, level, code) VALUES
               (gen_random_uuid(), '{g1}', 'Country', 'US'),
               (gen_random_uuid(), '{g1}', 'Subdivision', 'BY'),
               (gen_random_uuid(), '{g1}', 'City', 'Paris'),
               (gen_random_uuid(), '{g2}', 'Continent', 'AS'),
               (gen_random_uuid(), '{g2}', 'Country', 'de');
             INSERT INTO global_geo_blocks (id, level, code, block_type) VALUES
               (gen_random_uuid(), 'Country', 'RU', 'Ingress'),
               (gen_random_uuid(), 'Country', 'CN', 'Total'),
               (gen_random_uuid(), 'Country', 'KP', 'Business'),
               (gen_random_uuid(), 'Planet', 'MARS', 'Ingress');",
            g1 = self.id("owner_geo"),
            g2 = self.id("owner_geo2"),
        ))
        .await;
    }

    async fn exec(&self, sql: &str) {
        self.db
            .batch_execute(sql)
            .await
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"));
    }

    /// `d` days from the database's today, as `+3d` / `-1d` / `today`.
    fn day_offset(&self, date: Day) -> String {
        match datetime::days_between(date, self.today) {
            0 => "today".to_string(),
            n if n > 0 => format!("+{n}d"),
            n => format!("{n}d"),
        }
    }

    fn token_of(&self, owner: &str) -> String {
        // every seeded owner is a `SeedUser`; its token carries the matching sub
        let email = format!("{}@vezha.test", owner.replace('_', "-"));
        self.app
            .stub
            .mint(&crate::oidc_stub::TokenSpec::user(&email).sub(self.id(owner)))
    }

    /// The production route that generates a join OTP (the one the web UI
    /// calls); returns the code.
    async fn http_join_otp(&self, cluster: &str) -> String {
        let response = self
            .app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!("/api/clusters/{}/servers/generate-otp", self.id(cluster)),
                )
                .bearer(&self.token_of("owner"))
                .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(response.status.as_u16(), 200, "{}", response.text());
        response.json()["otp"].as_str().expect("an otp").to_string()
    }

    /// The production route that generates a reconnect OTP.
    async fn http_reconnect_otp(&self, cluster: &str, server: Uuid) -> String {
        let response = self
            .app
            .fetch(
                TestRequest::new(
                    "POST",
                    &format!(
                        "/api/clusters/{}/servers/{server}/reconnect-otp",
                        self.id(cluster)
                    ),
                )
                .bearer(&self.token_of("owner"))
                .client_ip(&next_client_ip()),
            )
            .await;
        assert_eq!(response.status.as_u16(), 200, "{}", response.text());
        response.json()["otp"].as_str().expect("an otp").to_string()
    }

    /// Forgets every customer's trial (VEZHA-164: the trial is minted once per customer, so a
    /// test that counts the licences of each of several joins of one owner starts every round
    /// from an owner who has none; a test of the rule itself never calls this).
    async fn forget_trials(&self) {
        self.exec("DELETE FROM licenses WHERE is_trial").await;
    }

    /// A join OTP row exactly as `generate_join_otp` writes it (both tables).
    async fn seed_join_otp(&self, cluster: &str, otp: &str, expires: &str) {
        let cluster = self.id(cluster);
        self.exec(&format!(
            "DELETE FROM cluster_join_otps WHERE cluster_id = '{cluster}';
             DELETE FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster}';
             INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '{otp}', {expires});
             INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('cluster_join', '{cluster}', '{otp}', {expires});"
        ))
        .await;
    }

    async fn seed_reconnect_otp(&self, server: &str, otp: &str, expires: &str) {
        let server = self.id(server);
        self.exec(&format!(
            "DELETE FROM server_reconnect_otps WHERE server_id = '{server}';
             DELETE FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{server}';
             INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '{otp}', {expires});
             INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('server_reconnect', '{server}', '{otp}', {expires});"
        ))
        .await;
    }

    /// How many guesses the stored join code of `cluster` has taken (VEZHA-165: the
    /// `attempts` column of `cluster_join_otps`).
    async fn join_attempts(&self, cluster: &str) -> i64 {
        self.count(&format!(
            "SELECT attempts::bigint FROM cluster_join_otps WHERE cluster_id = '{}'",
            self.id(cluster)
        ))
        .await
    }

    /// The same for the stored reconnect code of `server` (`server_reconnect_otps`).
    async fn reconnect_attempts(&self, server: &str) -> i64 {
        self.count(&format!(
            "SELECT attempts::bigint FROM server_reconnect_otps WHERE server_id = '{}'",
            self.id(server)
        ))
        .await
    }
}

const FUTURE: &str = "NOW() + interval '10 minutes'";

/// What every refusal of a join / reconnect code looks like (wrong, expired, unknown, locked).
const JOIN_REFUSAL: &str = "NotFound [0x000C0002] Invalid or expired OTP";
const RECONNECT_REFUSAL: &str = "NotFound [0x000C0003] Invalid or expired OTP";

/// The metadata of a status as sorted (name, value) pairs, without the `date` header (the
/// server stamps every response with the second it was sent in).
fn metadata_without_date(status: &tonic::Status) -> Vec<(String, Vec<u8>)> {
    let mut headers = status.metadata().clone().into_headers();
    headers.remove("date");
    let mut pairs: Vec<(String, Vec<u8>)> = headers
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
        .collect();
    pairs.sort();
    pairs
}

/// The same answer on every observable: code, message, details and metadata (but for the
/// time of day).
fn same_refusal(a: &tonic::Status, b: &tonic::Status) -> bool {
    a.code() == b.code()
        && a.message() == b.message()
        && a.details() == b.details()
        && metadata_without_date(a) == metadata_without_date(b)
}

// ---------------------------------------------------------------------------
// Snapshot plumbing
// ---------------------------------------------------------------------------

/// Records `text` as `snapshots/grpc/<name>.snap` (update mode from the
/// environment) after a final scrub: nothing that looks like key material, a
/// secret or a port may reach a snapshot.
fn record(name: &str, text: &str) {
    assert!(
        SNAPSHOTS.contains(&name),
        "snapshot `{name}` is not in SNAPSHOTS"
    );
    for forbidden in [
        "BEGIN CERTIFICATE",
        "BEGIN PRIVATE KEY",
        "PRIVATE KEY",
        SECRET_HEX,
    ] {
        assert!(
            !text.contains(forbidden),
            "snapshot `{name}` contains `{forbidden}`"
        );
    }
    let mut text = text.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if let Err(message) = verify_snapshot(SUITE, name, &text) {
        panic!("{message}");
    }
}

/// `Code message` of a status, the form every enrollment row uses.
fn status_text(status: &tonic::Status) -> String {
    format!("{:?} {}", status.code(), status.message())
}

fn join_request(cluster: impl ToString, otp: &str) -> grpc::JoinWithOtpRequest {
    grpc::JoinWithOtpRequest {
        otp: otp.to_string(),
        cluster_id: cluster.to_string(),
        hostname: "joiner-01".to_string(),
        os: "linux".to_string(),
        os_version: "6.1".to_string(),
        arch: "x86_64".to_string(),
    }
}

// ---------------------------------------------------------------------------
// GeoIP database built by the test
// ---------------------------------------------------------------------------

/// One record of the test GeoIP database.
struct GeoRecord {
    continent: &'static str,
    country: &'static str,
    subdivision: &'static str,
    city: &'static str,
}

fn mmdb_control(kind: u8, len: usize) -> Vec<u8> {
    assert!(len < 29, "test records are small");
    if kind <= 7 {
        vec![(kind << 5) | len as u8]
    } else {
        vec![len as u8, kind - 7]
    }
}

fn mmdb_str(s: &str) -> Vec<u8> {
    let mut out = mmdb_control(2, s.len());
    out.extend_from_slice(s.as_bytes());
    out
}

fn mmdb_uint(kind: u8, value: u64) -> Vec<u8> {
    let bytes: Vec<u8> = value
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    let mut out = mmdb_control(kind, bytes.len());
    out.extend(bytes);
    out
}

fn mmdb_map(entries: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let mut out = mmdb_control(7, entries.len());
    for (key, value) in entries {
        out.extend(mmdb_str(key));
        out.extend(value);
    }
    out
}

fn mmdb_array(items: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = mmdb_control(11, items.len());
    for item in items {
        out.extend(item);
    }
    out
}

fn geo_record_bytes(record: &GeoRecord) -> Vec<u8> {
    let mut entries = vec![
        (
            "continent",
            mmdb_map(vec![("code", mmdb_str(record.continent))]),
        ),
        (
            "country",
            mmdb_map(vec![("iso_code", mmdb_str(record.country))]),
        ),
    ];
    if !record.subdivision.is_empty() {
        entries.push((
            "subdivisions",
            mmdb_array(vec![mmdb_map(vec![(
                "iso_code",
                mmdb_str(record.subdivision),
            )])]),
        ));
    }
    if !record.city.is_empty() {
        entries.push((
            "city",
            mmdb_map(vec![(
                "names",
                mmdb_map(vec![("en", mmdb_str(record.city))]),
            )]),
        ));
    }
    mmdb_map(entries)
}

#[derive(Clone, Copy)]
enum Child {
    Empty,
    Node(usize),
    Data(usize),
}

/// A MaxMind DB (IPv4 tree, 24-bit records) holding exactly `entries`
/// (`"a.b.c.d/len"` prefixes that do not overlap), built by hand from the
/// format specification so that a test needs no database file.
fn build_geoip(entries: &[(&str, GeoRecord)]) -> maxminddb::Reader<Vec<u8>> {
    let mut nodes: Vec<[Child; 2]> = vec![[Child::Empty; 2]];
    let mut data: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for (index, (cidr, record)) in entries.iter().enumerate() {
        offsets.push(data.len());
        data.extend(geo_record_bytes(record));
        let (ip, len) = cidr.split_once('/').expect("a CIDR");
        let ip: std::net::Ipv4Addr = ip.parse().expect("an IPv4 prefix");
        let len: u32 = len.parse().expect("a prefix length");
        let bits = u32::from(ip);
        let mut current = 0usize;
        for depth in 0..len {
            let bit = ((bits >> (31 - depth)) & 1) as usize;
            if depth == len - 1 {
                nodes[current][bit] = Child::Data(index);
            } else {
                match nodes[current][bit] {
                    Child::Node(next) => current = next,
                    Child::Empty => {
                        nodes.push([Child::Empty; 2]);
                        let next = nodes.len() - 1;
                        nodes[current][bit] = Child::Node(next);
                        current = next;
                    }
                    Child::Data(_) => panic!("overlapping prefixes in the test GeoIP database"),
                }
            }
        }
    }
    let node_count = nodes.len();
    let record_value = |child: Child| -> u32 {
        match child {
            Child::Empty => node_count as u32,
            Child::Node(n) => n as u32,
            Child::Data(d) => (node_count + 16 + offsets[d]) as u32,
        }
    };
    let mut bytes: Vec<u8> = Vec::new();
    for node in &nodes {
        for child in node {
            let value = record_value(*child);
            bytes.extend_from_slice(&value.to_be_bytes()[1..]);
        }
    }
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend(data);
    bytes.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    bytes.extend(mmdb_map(vec![
        ("binary_format_major_version", mmdb_uint(5, 2)),
        ("binary_format_minor_version", mmdb_uint(5, 0)),
        ("build_epoch", mmdb_uint(9, 1_700_000_000)),
        ("database_type", mmdb_str("GeoIP2-City")),
        (
            "description",
            mmdb_map(vec![("en", mmdb_str("vezha test"))]),
        ),
        ("ip_version", mmdb_uint(5, 4)),
        ("languages", mmdb_array(vec![mmdb_str("en")])),
        ("node_count", mmdb_uint(6, node_count as u64)),
        ("record_size", mmdb_uint(5, 24)),
    ]));
    maxminddb::Reader::from_source(bytes).expect("the hand-built GeoIP database is readable")
}

// ---------------------------------------------------------------------------
// X.509: a small DER reader and the CA verification
// ---------------------------------------------------------------------------

struct Der<'a> {
    tag: u8,
    body: &'a [u8],
}

fn der_read(input: &[u8]) -> (Der<'_>, &[u8]) {
    let tag = input[0];
    let (len, offset) = if input[1] < 0x80 {
        (input[1] as usize, 2)
    } else {
        let n = (input[1] & 0x7f) as usize;
        let mut len = 0usize;
        for byte in &input[2..2 + n] {
            len = (len << 8) | *byte as usize;
        }
        (len, 2 + n)
    };
    (
        Der {
            tag,
            body: &input[offset..offset + len],
        },
        &input[offset + len..],
    )
}

fn der_children(body: &[u8]) -> Vec<Der<'_>> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (item, tail) = der_read(rest);
        out.push(item);
        rest = tail;
    }
    out
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// What the checks need from one certificate.
#[derive(Debug)]
struct CertFacts {
    version: u8,
    serial: Vec<u8>,
    signature_algorithm_is_ecdsa_sha256: bool,
    issuer_cn: String,
    subject_cn: String,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    not_before: i64,
    not_after: i64,
    public_key: Vec<u8>,
    key_usage: Vec<&'static str>,
    extended_key_usage_client_auth_only: Option<bool>,
    san_uris: Vec<String>,
    /// Subject alternative names that are not URIs (DNS, IP, e-mail, ...).
    san_other_names: usize,
    is_ca: Option<bool>,
    /// `pathLenConstraint` of the basic constraints, when present.
    path_len: Option<u8>,
}

fn pem_to_der(pem: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let text = std::str::from_utf8(pem).expect("PEM is text");
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .expect("PEM body is base64")
}

fn der_name_cn(name: &Der<'_>) -> String {
    for rdn in der_children(name.body) {
        for attribute in der_children(rdn.body) {
            let parts = der_children(attribute.body);
            if parts[0].body == OID_COMMON_NAME {
                return String::from_utf8_lossy(parts[1].body).into_owned();
            }
        }
    }
    String::new()
}

fn der_time(item: &Der<'_>) -> i64 {
    let text = std::str::from_utf8(item.body).expect("ASCII time");
    let format = match item.tag {
        0x17 => "%y%m%d%H%M%SZ",
        0x18 => "%Y%m%d%H%M%SZ",
        other => panic!("unexpected time tag {other:#x}"),
    };
    unix_of_utc_digits(text, format).expect("a certificate time")
}

fn parse_cert(der: &[u8]) -> CertFacts {
    let (certificate, _) = der_read(der);
    let parts = der_children(certificate.body);
    let tbs = der_children(parts[0].body);
    let mut index = 0;
    let mut version = 1;
    if tbs[0].tag == 0xa0 {
        version = der_children(tbs[0].body)[0].body[0] + 1;
        index = 1;
    }
    let serial = tbs[index].body.to_vec();
    let algorithm = der_children(tbs[index + 1].body);
    let issuer = &tbs[index + 2];
    let validity = der_children(tbs[index + 3].body);
    let subject = &tbs[index + 4];
    let spki = der_children(tbs[index + 5].body);
    let mut facts = CertFacts {
        version,
        serial,
        signature_algorithm_is_ecdsa_sha256: algorithm[0].body == OID_ECDSA_SHA256,
        issuer_cn: der_name_cn(issuer),
        subject_cn: der_name_cn(subject),
        issuer_der: issuer.body.to_vec(),
        subject_der: subject.body.to_vec(),
        not_before: der_time(&validity[0]),
        not_after: der_time(&validity[1]),
        public_key: spki[1].body[1..].to_vec(),
        key_usage: Vec::new(),
        extended_key_usage_client_auth_only: None,
        san_uris: Vec::new(),
        san_other_names: 0,
        is_ca: None,
        path_len: None,
    };
    for item in &tbs[index + 6..] {
        if item.tag != 0xa3 {
            continue;
        }
        let extensions = der_children(der_children(item.body)[0].body);
        for extension in extensions {
            let fields = der_children(extension.body);
            let oid = fields[0].body;
            let value = fields.last().expect("an extension value").body;
            if oid == OID_KEY_USAGE {
                let (bits, _) = der_read(value);
                let names = [
                    "digitalSignature",
                    "nonRepudiation",
                    "keyEncipherment",
                    "dataEncipherment",
                    "keyAgreement",
                    "keyCertSign",
                    "cRLSign",
                    "encipherOnly",
                    "decipherOnly",
                ];
                for (i, name) in names.iter().enumerate() {
                    let byte = bits.body.get(1 + i / 8).copied().unwrap_or(0);
                    if byte & (0x80 >> (i % 8)) != 0 {
                        facts.key_usage.push(name);
                    }
                }
            } else if oid == OID_EKU {
                let (sequence, _) = der_read(value);
                let usages = der_children(sequence.body);
                facts.extended_key_usage_client_auth_only =
                    Some(usages.len() == 1 && usages[0].body == OID_EKU_CLIENT_AUTH);
            } else if oid == OID_SAN {
                let (sequence, _) = der_read(value);
                for name in der_children(sequence.body) {
                    if name.tag == 0x86 {
                        facts
                            .san_uris
                            .push(String::from_utf8_lossy(name.body).into_owned());
                    } else {
                        facts.san_other_names += 1;
                    }
                }
            } else if oid == OID_BASIC_CONSTRAINTS {
                let (sequence, _) = der_read(value);
                let inner = der_children(sequence.body);
                facts.is_ca = Some(
                    inner
                        .first()
                        .is_some_and(|b| b.tag == 0x01 && b.body == [0xff]),
                );
                facts.path_len = inner
                    .iter()
                    .find(|b| b.tag == 0x02)
                    .map(|b| *b.body.last().expect("a path length"));
            }
        }
    }
    facts
}

/// Chain verification with `webpki` against `ca_der` as the only trust anchor,
/// at `at` (Unix seconds), for `usage`.
fn verify_chain(
    leaf_der: &[u8],
    ca_der: &[u8],
    usage: webpki::KeyUsage,
    at: i64,
) -> Result<(), webpki::Error> {
    use rustls_pki_types::{CertificateDer, UnixTime};
    let leaf = CertificateDer::from(leaf_der);
    let ca = CertificateDer::from(ca_der);
    let anchor = webpki::anchor_from_trusted_cert(&ca)?;
    let end_entity = webpki::EndEntityCert::try_from(&leaf)?;
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(at as u64)),
            usage,
            None,
            None,
        )
        .map(|_| ())
}

/// A bootstrap token is `<server id>:<32 lower-case hex>`.
fn assert_bootstrap_shape(token: &str, server: Uuid) {
    let (id, rest) = token.split_once(':').expect("a `:` in the bootstrap token");
    assert_eq!(id, server.to_string(), "the token names the server");
    assert_eq!(rest.len(), 32, "{token}");
    assert!(
        rest.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

// ---------------------------------------------------------------------------
// Enrollment: probes and helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct Probe {
    servers: i64,
    join_otps: i64,
    reconnect_otps: i64,
    unified_otps: i64,
    licences: i64,
    assignments: i64,
    audit: i64,
}

async fn probe(world: &World, cluster: Uuid, owner: Uuid) -> Probe {
    Probe {
        servers: world
            .count(&format!("SELECT count(*) FROM servers WHERE cluster_id = '{cluster}'"))
            .await,
        join_otps: world
            .count(&format!(
                "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{cluster}'"
            ))
            .await,
        reconnect_otps: world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps r JOIN servers s ON s.id = r.server_id WHERE s.cluster_id = '{cluster}'"
            ))
            .await,
        unified_otps: world
            .count(&format!(
                "SELECT count(*) FROM otps WHERE subject_id = '{cluster}' OR subject_id IN (SELECT id FROM servers WHERE cluster_id = '{cluster}')"
            ))
            .await,
        licences: world
            .count(&format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}'"))
            .await,
        assignments: world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments a JOIN servers s ON s.id = a.server_id WHERE s.cluster_id = '{cluster}'"
            ))
            .await,
        audit: world
            .count(&format!("SELECT count(*) FROM audit_log WHERE cluster_id = '{cluster}'"))
            .await,
    }
}

/// `servers 3 -> 4 | join otp 1 -> 0 | ...`, only what changed ("no change"
/// when nothing did).
fn probe_delta(before: &Probe, after: &Probe) -> String {
    let mut parts = Vec::new();
    for (name, b, a) in [
        ("servers", before.servers, after.servers),
        ("join otp rows", before.join_otps, after.join_otps),
        (
            "reconnect otp rows",
            before.reconnect_otps,
            after.reconnect_otps,
        ),
        ("unified otps rows", before.unified_otps, after.unified_otps),
        ("licences of the owner", before.licences, after.licences),
        ("licence assignments", before.assignments, after.assignments),
        ("audit rows", before.audit, after.audit),
    ] {
        if b != a {
            parts.push(format!("{name} {b} -> {a}"));
        }
    }
    if parts.is_empty() {
        "no change".to_string()
    } else {
        parts.join(" | ")
    }
}

fn owner_of(cluster: &str) -> &'static str {
    CLUSTERS
        .iter()
        .find(|(c, _)| *c == cluster)
        .map(|(_, o)| *o)
        .expect("a seeded cluster")
}

/// One join row: seeds the OTP (when asked), calls, and describes the outcome
/// and what the call changed in the database.
async fn join_row(
    world: &World,
    client: &EnrollmentClient,
    label: &str,
    cluster: &str,
    seed: Option<(&str, &str)>,
    request: grpc::JoinWithOtpRequest,
) -> (String, Result<grpc::JoinWithOtpResponse, tonic::Status>) {
    let cluster_id = world.id(cluster);
    let owner_id = world.id(owner_of(cluster));
    if let Some((otp, expires)) = seed {
        world.seed_join_otp(cluster, otp, expires).await;
    }
    let before = probe(world, cluster_id, owner_id).await;
    let result = client.join_with_otp(request.clone()).await;
    let after = probe(world, cluster_id, owner_id).await;
    let outcome = match &result {
        Ok(response) => {
            let server: Uuid = response.server_id.parse().expect("a server id");
            assert_bootstrap_shape(&response.bootstrap_token, server);
            let row = world
                .db
                .query_one(
                    "SELECT name, hostname, os, pinned_ip, platform_paused, ingest_mode FROM servers WHERE id = $1",
                    &[&server],
                )
                .await
                .expect("the new server row");
            let name: String = row.get("name");
            let hostname: String = row.get("hostname");
            let os: String = row.get("os");
            let shorten = |s: &str| {
                if s.len() > 40 {
                    format!("<{} bytes>", s.len())
                } else {
                    format!("{s:?}")
                }
            };
            format!(
                "OK server=<new> bootstrap=<server>:<32 hex> pinned_ip={:?} cluster_name={:?}\n    row: name={} hostname={} os={} pinned_ip={:?} paused={} ingest={}",
                response.pinned_ip,
                response.cluster_name,
                shorten(&name),
                shorten(&hostname),
                shorten(&os),
                row.get::<_, String>("pinned_ip"),
                row.get::<_, bool>("platform_paused"),
                row.get::<_, String>("ingest_mode"),
            )
        }
        Err(status) => status_text(status),
    };
    (
        format!(
            "{label}\n  -> {outcome}\n  db: {}",
            probe_delta(&before, &after)
        ),
        result,
    )
}

// ---------------------------------------------------------------------------
// ENROLLMENT: JoinWithOtp
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn enrollment_join_matrix() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let mut rows: Vec<String> = Vec::new();
    let mut add =
        |row: (String, Result<grpc::JoinWithOtpResponse, tonic::Status>)| rows.push(row.0);

    add(join_row(
        &world,
        &client,
        "valid OTP",
        "c_main",
        Some(("222222", FUTURE)),
        join_request(main, "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "the same OTP again (it was consumed)",
        "c_main",
        None,
        join_request(main, "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, hostname empty (the server is named `unknown`)",
        "c_main",
        Some(("222222", FUTURE)),
        {
            let mut r = join_request(main, "222222");
            r.hostname.clear();
            r
        },
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, hostname only blanks",
        "c_main",
        Some(("222222", FUTURE)),
        {
            let mut r = join_request(main, "222222");
            r.hostname = "   ".to_string();
            r
        },
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, hostname 100000 bytes (cut to 253, VEZHA-169)",
        "c_main",
        Some(("222222", FUTURE)),
        {
            let mut r = join_request(main, "222222");
            r.hostname = "h".repeat(100_000);
            r
        },
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, hostname with a newline and markup (the newline is dropped, the markup kept as text)",
        "c_main",
        Some(("222222", FUTURE)),
        {
            let mut r = join_request(main, "222222");
            r.hostname = "a\n<b>".to_string();
            r
        },
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, os empty",
        "c_main",
        Some(("222222", FUTURE)),
        {
            let mut r = join_request(main, "222222");
            r.os.clear();
            r
        },
    )
    .await);
    add(join_row(
        &world,
        &client,
        "valid OTP, cluster id in upper case",
        "c_main",
        Some(("222222", FUTURE)),
        join_request(main.to_string().to_uppercase(), "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "wrong OTP (6 digits)",
        "c_main",
        Some(("222222", FUTURE)),
        join_request(main, "222223"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "empty OTP",
        "c_main",
        None,
        join_request(main, ""),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "OTP with a trailing space",
        "c_main",
        None,
        join_request(main, "222222 "),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "OTP with a leading zero added",
        "c_main",
        None,
        join_request(main, "0222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "the OTP of ANOTHER cluster of the same owner",
        "c_main",
        {
            world.seed_join_otp("c_other", "444444", FUTURE).await;
            Some(("222222", FUTURE))
        },
        join_request(main, "444444"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "expired OTP (one minute ago)",
        "c_main",
        Some(("222222", "NOW() - interval '1 minute'")),
        join_request(main, "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "no OTP row at all",
        "c_main",
        {
            world
                .exec(&format!(
                    "DELETE FROM cluster_join_otps WHERE cluster_id = '{main}'"
                ))
                .await;
            None
        },
        join_request(main, "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "unknown cluster id",
        "c_main",
        Some(("222222", FUTURE)),
        join_request(Uuid::new_v4(), "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "cluster id is not a UUID",
        "c_main",
        None,
        join_request("not-a-uuid", "222222"),
    )
    .await);
    add(join_row(
        &world,
        &client,
        "cluster id empty",
        "c_main",
        None,
        join_request("", "222222"),
    )
    .await);
    for (label, cluster) in [
        ("valid OTP, owner BLOCKED", "c_blocked"),
        ("valid OTP, owner DELETED", "c_deleted"),
        (
            "valid OTP, owner platform-paused with a bogus licence level",
            "c_paused",
        ),
        ("valid OTP, owner with the Reject IP policy", "c_reject"),
    ] {
        let id = world.id(cluster);
        add(join_row(
            &world,
            &client,
            label,
            cluster,
            Some(("555555", FUTURE)),
            join_request(id, "555555"),
        )
        .await);
    }
    let text = format!(
        "gRPC Enrollment/JoinWithOtp on the real server (loopback). Database: the ingress world.\n\
         Every row: the request, the status or response, the rows the call changed (a row not\n\
         listed did not change). `<new>` is the id of the server created.\n\n{}",
        rows.join("\n\n")
    );
    record("enrollment_join_matrix", &world.norm().text(&text));
}

// ---------------------------------------------------------------------------
// ENROLLMENT: ReconnectWithOtp and MintCert
// ---------------------------------------------------------------------------

async fn reconnect_row(
    world: &World,
    client: &EnrollmentClient,
    label: &str,
    server: &str,
    seed: Option<(&str, &str)>,
    request: grpc::ReconnectWithOtpRequest,
) -> (
    String,
    Result<grpc::ReconnectWithOtpResponse, tonic::Status>,
) {
    let cluster = SERVERS
        .iter()
        .find(|s| s.name == server)
        .map(|s| s.cluster)
        .expect("a seeded server");
    let cluster_id = world.id(cluster);
    let owner_id = world.id(owner_of(cluster));
    if let Some((otp, expires)) = seed {
        world.seed_reconnect_otp(server, otp, expires).await;
    }
    let before = probe(world, cluster_id, owner_id).await;
    let result = client.reconnect_with_otp(request).await;
    let after = probe(world, cluster_id, owner_id).await;
    let outcome = match &result {
        Ok(response) => {
            assert_bootstrap_shape(&response.bootstrap_token, world.id(server));
            "OK bootstrap=<server>:<32 hex>".to_string()
        }
        Err(status) => status_text(status),
    };
    (
        format!(
            "{label}\n  -> {outcome}\n  db: {}",
            probe_delta(&before, &after)
        ),
        result,
    )
}

fn reconnect_request(server: impl ToString, otp: &str) -> grpc::ReconnectWithOtpRequest {
    grpc::ReconnectWithOtpRequest {
        server_id: server.to_string(),
        reconnect_otp: otp.to_string(),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn enrollment_reconnect_matrix() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let total = world.id("s_total");
    let mut rows: Vec<String> = Vec::new();
    let mut add = |row: (
        String,
        Result<grpc::ReconnectWithOtpResponse, tonic::Status>,
    )| { rows.push(row.0) };

    // the OTP comes from the production route (`generate_reconnect_otp`) for the first row
    let http_otp = world
        .http_reconnect_otp("c_main", world.id("s_total"))
        .await;
    add(reconnect_row(
        &world,
        &client,
        "valid OTP made by the web API route",
        "s_total",
        None,
        reconnect_request(total, &http_otp),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "the same OTP again (it was consumed)",
        "s_total",
        None,
        reconnect_request(total, &http_otp),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "valid OTP (seeded)",
        "s_total",
        Some(("111111", FUTURE)),
        reconnect_request(total, "111111"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "valid OTP, server id in upper case",
        "s_total",
        Some(("111111", FUTURE)),
        reconnect_request(total.to_string().to_uppercase(), "111111"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "wrong OTP",
        "s_total",
        Some(("111111", FUTURE)),
        reconnect_request(total, "111112"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "empty OTP",
        "s_total",
        None,
        reconnect_request(total, ""),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "OTP of ANOTHER server of the cluster",
        "s_total",
        {
            world.seed_reconnect_otp("s_360", "777777", FUTURE).await;
            None
        },
        reconnect_request(total, "777777"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "expired OTP",
        "s_total",
        Some(("111111", "NOW() - interval '1 second'")),
        reconnect_request(total, "111111"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "no OTP row",
        "s_360",
        {
            world
                .exec(&format!(
                    "DELETE FROM server_reconnect_otps WHERE server_id = '{}'",
                    world.id("s_360")
                ))
                .await;
            None
        },
        reconnect_request(world.id("s_360"), "777777"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "unknown server id",
        "s_total",
        None,
        reconnect_request(Uuid::new_v4(), "111111"),
    )
    .await);
    add(reconnect_row(
        &world,
        &client,
        "server id is not a UUID",
        "s_total",
        None,
        reconnect_request("nope", "111111"),
    )
    .await);
    for (label, server) in [
        ("valid OTP, owner BLOCKED", "s_blocked_owner"),
        ("valid OTP, owner DELETED", "s_deleted_owner"),
        (
            "valid OTP, server of a paused platform owner",
            "s_owner_paused",
        ),
        ("valid OTP, platform-paused server", "s_paused"),
    ] {
        let id = world.id(server);
        add(reconnect_row(
            &world,
            &client,
            label,
            server,
            Some(("888888", FUTURE)),
            reconnect_request(id, "888888"),
        )
        .await);
    }
    let text = format!(
        "gRPC Enrollment/ReconnectWithOtp on the real server (loopback). Database: the ingress world.\n\
         Same layout as the join matrix. A reconnect changes no server row and no licence.\n\n{}",
        rows.join("\n\n")
    );
    record("enrollment_reconnect_matrix", &world.norm().text(&text));
}

/// Joins a new server of `cluster` the production way: the OTP from the web
/// API route, `JoinWithOtp`, then `MintCert`.
struct Enrolled {
    server: Uuid,
    mint: grpc::MintCertResponse,
}

async fn enrol(world: &World, client: &EnrollmentClient, cluster: &str) -> Enrolled {
    let otp = world.http_join_otp(cluster).await;
    let join = client
        .join_with_otp(join_request(world.id(cluster), &otp))
        .await
        .expect("join with the OTP");
    let mint = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("mint the certificate");
    Enrolled {
        server: join.server_id.parse().expect("a server id"),
        mint,
    }
}

async fn mint_row(
    world: &World,
    client: &EnrollmentClient,
    label: &str,
    server: Option<Uuid>,
    token: &str,
) -> (String, Result<grpc::MintCertResponse, tonic::Status>) {
    let before = match server {
        Some(id) => Some(
            world
                .text(&format!(
                    "SELECT COALESCE(encode(identity_secret, 'hex'), '') FROM servers WHERE id = '{id}'"
                ))
                .await,
        ),
        None => None,
    };
    let result = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: token.to_string(),
            ..Default::default()
        })
        .await;
    let after = match server {
        Some(id) => Some(
            world
                .text(&format!(
                    "SELECT COALESCE(encode(identity_secret, 'hex'), '') FROM servers WHERE id = '{id}'"
                ))
                .await,
        ),
        None => None,
    };
    let outcome = match &result {
        Ok(r) => format!(
            "OK cert+key+ca (PEM), validity {}s, serial {} hex chars, identity secret {} hex chars",
            r.not_after.as_ref().unwrap().seconds - r.not_before.as_ref().unwrap().seconds,
            r.serial.len(),
            r.identity_secret_hex.len(),
        ),
        Err(status) => status_text(status),
    };
    let secret = match (&before, &after) {
        (Some(b), Some(a)) if b == a => "identity_secret unchanged".to_string(),
        (Some(b), Some(a)) if b.is_empty() => {
            assert_eq!(a.len(), 64);
            "identity_secret none -> set (32 bytes)".to_string()
        }
        (Some(_), Some(_)) => "identity_secret rotated".to_string(),
        _ => "no server to look at".to_string(),
    };
    (format!("{label}\n  -> {outcome}\n  db: {secret}"), result)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn enrollment_mint_matrix() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let mut rows: Vec<String> = Vec::new();

    // a token from JoinWithOtp
    let otp = world.http_join_otp("c_main").await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await
        .expect("join");
    let server: Uuid = join.server_id.parse().unwrap();
    let token = join.bootstrap_token.clone();
    rows.push(
        mint_row(
            &world,
            &client,
            "token from JoinWithOtp",
            Some(server),
            &token,
        )
        .await
        .0,
    );
    rows.push(
        mint_row(
            &world,
            &client,
            "the same token again (it was single-use)",
            Some(server),
            &token,
        )
        .await
        .0,
    );
    rows.push(
        mint_row(&world, &client, "empty token", Some(server), "")
            .await
            .0,
    );
    rows.push(
        mint_row(
            &world,
            &client,
            "unknown token (random)",
            Some(server),
            &format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().simple()),
        )
        .await
        .0,
    );
    rows.push(
        mint_row(
            &world,
            &client,
            "guessed token: the real server id, a random suffix",
            Some(server),
            &format!("{server}:{}", Uuid::new_v4().simple()),
        )
        .await
        .0,
    );
    rows.push(
        mint_row(
            &world,
            &client,
            "token without a colon",
            Some(server),
            "garbage",
        )
        .await
        .0,
    );

    // a token from ReconnectWithOtp of a server that already has a secret: rotated
    world.seed_reconnect_otp("s_secret", "999999", FUTURE).await;
    let reconnect = client
        .reconnect_with_otp(reconnect_request(world.id("s_secret"), "999999"))
        .await
        .expect("reconnect");
    rows.push(
        mint_row(
            &world,
            &client,
            "token from ReconnectWithOtp, the server already has an identity secret",
            Some(world.id("s_secret")),
            &reconnect.bootstrap_token,
        )
        .await
        .0,
    );

    // the server is deleted between the OTP and the mint
    let otp = world.http_join_otp("c_main").await;
    let join2 = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await
        .expect("join");
    let gone: Uuid = join2.server_id.parse().unwrap();
    world
        .exec(&format!("DELETE FROM servers WHERE id = '{gone}'"))
        .await;
    rows.push(
        mint_row(
            &world,
            &client,
            "valid token, the server was deleted meanwhile",
            None,
            &join2.bootstrap_token,
        )
        .await
        .0,
    );
    rows.push(
        mint_row(
            &world,
            &client,
            "the same token after that (it went with the server)",
            None,
            &join2.bootstrap_token,
        )
        .await
        .0,
    );

    // two mints of ONE token at the same time: the take is one DELETE ... RETURNING
    let otp = world.http_join_otp("c_main").await;
    let join3 = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await
        .expect("join");
    let racers: Vec<_> = (0..2)
        .map(|_| {
            let client = client.clone();
            let token = join3.bootstrap_token.clone();
            tokio::spawn(async move {
                client
                    .mint_cert(grpc::MintCertRequest {
                        bootstrap_token: token,
                        ..Default::default()
                    })
                    .await
            })
        })
        .collect();
    let mut wins = 0;
    let mut refused = Vec::new();
    for racer in join_with_progress("a mint racer", racers, NO_PROGRESS, PROGRESS_CAP).await {
        match racer {
            Ok(_) => wins += 1,
            Err(status) => refused.push(status_text(&status)),
        }
    }
    assert_eq!(wins, 1, "exactly one concurrent mint wins");
    rows.push(format!(
        "two concurrent mints of one token\n  -> exactly 1 OK, the other: {}",
        refused.join(" / ")
    ));

    // owner blocked AFTER the join: MintCert refuses it as it refuses any token that cannot be
    // used (VEZHA-163 QA; JoinWithOtp refuses a blocked owner, so the token is issued while the
    // owner is still in good standing and the owner is blocked before it is used)
    world.seed_join_otp("c_blocked", "565656", FUTURE).await;
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NULL WHERE id = '{}'",
            world.id("owner_blocked")
        ))
        .await;
    let join4 = client
        .join_with_otp(join_request(world.id("c_blocked"), "565656"))
        .await
        .expect("join");
    world
        .exec(&format!(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = '{}'",
            world.id("owner_blocked")
        ))
        .await;
    rows.push(
        mint_row(
            &world,
            &client,
            "token of a server whose owner was BLOCKED after the join",
            Some(join4.server_id.parse().unwrap()),
            &join4.bootstrap_token,
        )
        .await
        .0,
    );

    let text = format!(
        "gRPC Enrollment/MintCert on the real server (loopback). Database: the ingress world.\n\
         The token is `<server id>:<32 hex>` from JoinWithOtp / ReconnectWithOtp, kept in the\n\
         memory of the process that issued it.\n\n{}",
        rows.join("\n\n")
    );
    record("enrollment_mint_matrix", &world.norm().text(&text));
}

/// VEZHA-178 / VEZHA-181: the renewal by proof and the acknowledgement, row by row (the rows of
/// the token mint above are unchanged: the old request shape is answered as before).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn enrollment_mint_renewal_matrix() {
    identity_rotation_tests::renewal_matrix().await;
}

/// The two-phase rotation end to end: a renewal, an acknowledgement, and then only the NEW secret
/// authenticates (VEZHA-181).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_acknowledged_rotation_retires_the_old_secret_and_the_new_one_authenticates() {
    identity_rotation_tests::acknowledged_rotation_retires_the_old_secret().await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_minted_certificate_verifies_against_the_internal_ca_and_the_rows_are_persisted() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    assert_eq!(
        world.count("SELECT count(*) FROM ca_credentials").await,
        0,
        "the CA row is created by the first mint"
    );
    let cluster = world.id("c_main");
    let owner = world.id("owner");
    let before = probe(&world, cluster, owner).await;
    let enrolled = enrol(&world, &client, "c_main").await;
    let after = probe(&world, cluster, owner).await;
    // VEZHA-167: the rows the enrolment wrote (action, actor type; the ids are not recorded),
    // read before the second mint below adds its own
    let enrolment_actions = world
        .text(&format!(
            "SELECT COALESCE(string_agg(action || ' by ' || actor_type, ', ' ORDER BY created_at, action), 'none') \
             FROM audit_log WHERE cluster_id = '{cluster}' AND action <> 'JoinOtpGenerate'"
        ))
        .await;
    let server = enrolled.server;
    let mint = &enrolled.mint;
    let now = datetime::unix_now();

    // --- the CA row and the chain sent to the agent -------------------------
    assert_eq!(world.count("SELECT count(*) FROM ca_credentials").await, 1);
    let ca_pem = world
        .text("SELECT cert_pem FROM ca_credentials WHERE id = 1")
        .await;
    assert_eq!(
        mint.ca_chain_pem,
        ca_pem.as_bytes(),
        "the chain sent to the agent is the stored CA certificate"
    );
    let ca_der = pem_to_der(&mint.ca_chain_pem);
    let leaf_der = pem_to_der(&mint.client_cert_pem);
    let ca = parse_cert(&ca_der);
    let leaf = parse_cert(&leaf_der);

    // --- the CA ---------------------------------------------------------------
    assert_eq!(ca.version, 3);
    assert_eq!(ca.subject_cn, "Vezha Internal Agent CA");
    assert_eq!(ca.issuer_cn, ca.subject_cn, "self-signed");
    assert_eq!(ca.is_ca, Some(true));
    assert_eq!(ca.path_len, None, "no path length constraint on the CA");
    assert_eq!(ca.key_usage, ["keyCertSign", "cRLSign"]);
    let ca_days = (ca.not_after - ca.not_before) / 86_400;
    assert_eq!(ca_days, 3650, "a 10-year CA");
    assert!((ca.not_before - now).abs() < 120, "the CA starts now");

    // --- the agent certificate ---------------------------------------------
    assert_eq!(leaf.version, 3);
    assert_eq!(leaf.subject_cn, server.to_string(), "CN is the server id");
    assert_eq!(
        leaf.san_uris,
        [format!("spiffe://vezha/server/{server}")],
        "the SPIFFE URI SAN"
    );
    assert_eq!(
        leaf.san_other_names, 0,
        "no DNS, IP or e-mail name next to the SPIFFE URI"
    );
    assert_eq!(leaf.issuer_cn, "Vezha Internal Agent CA");
    assert_eq!(
        leaf.issuer_der, ca.subject_der,
        "the issuer is the CA's subject"
    );
    assert_eq!(leaf.is_ca, None, "no basic constraints: not a CA");
    assert_eq!(leaf.key_usage, ["digitalSignature", "keyEncipherment"]);
    assert_eq!(leaf.extended_key_usage_client_auth_only, Some(true));
    assert!(leaf.signature_algorithm_is_ecdsa_sha256);
    assert_eq!((leaf.not_after - leaf.not_before) / 86_400, 30, "30 days");
    assert!((leaf.not_before - now).abs() < 120, "valid from now");
    // a 16-byte random serial: DER writes an INTEGER without leading zero bytes
    // and adds one when the top bit is set, so compare the numbers
    let significant =
        |bytes: &[u8]| -> Vec<u8> { bytes.iter().copied().skip_while(|b| *b == 0).collect() };
    let response_serial = hex::decode(&mint.serial).expect("a hex serial");
    assert_eq!(
        response_serial.len(),
        16,
        "a 16-byte serial in the response"
    );
    assert_eq!(
        significant(&leaf.serial),
        significant(&response_serial),
        "the response serial is the certificate's"
    );
    let nb = mint.not_before.as_ref().expect("not_before");
    let na = mint.not_after.as_ref().expect("not_after");
    assert_eq!(
        nb.seconds, leaf.not_before,
        "the response window is the certificate's"
    );
    assert_eq!(na.seconds, leaf.not_after);

    // --- the chain, with webpki ---------------------------------------------
    use webpki::KeyUsage;
    let inside = leaf.not_before + 3600;
    verify_chain(&leaf_der, &ca_der, KeyUsage::client_auth(), inside)
        .expect("the agent certificate chains to the internal CA for client auth");
    verify_chain(
        &leaf_der,
        &ca_der,
        KeyUsage::required(OID_EKU_CLIENT_AUTH),
        inside,
    )
    .expect("and the client-auth usage is REQUIRED-present");
    assert!(
        verify_chain(&leaf_der, &ca_der, KeyUsage::server_auth(), inside).is_err(),
        "the certificate is not valid as a TLS server certificate"
    );
    // NOTE: the CA is created by the first mint, a moment before the leaf, so one
    // hour before the leaf's window is also before the CA's: that row shows only
    // that the chain is refused outside the validity window. One hour AFTER the
    // leaf's window is inside the CA's 10 years, so that row isolates the leaf.
    assert!(
        verify_chain(
            &leaf_der,
            &ca_der,
            KeyUsage::client_auth(),
            leaf.not_before - 3600
        )
        .is_err(),
        "not valid before its window (and before the CA's)"
    );
    // VEZHA-177: the leaf's `notBefore` is backdated by `AGENT_CERT_BACKDATE_SECS`, so a leaf minted
    // right after the CA that the same mint created may start up to that much before the CA (nothing
    // checks the time of a trust anchor); the CA is still the older one by more than that otherwise
    assert!(
        ca.not_before - crate::ca::AGENT_CERT_BACKDATE_SECS <= leaf.not_before,
        "the CA is the older one (within the backdate)"
    );
    assert!(
        leaf.not_after + 3600 > ca.not_before && leaf.not_after + 3600 < ca.not_after,
        "the after-window time is inside the CA's validity"
    );
    assert!(
        verify_chain(
            &leaf_der,
            &ca_der,
            KeyUsage::client_auth(),
            leaf.not_after + 3600
        )
        .is_err(),
        "not valid after its window (the CA is still valid: the leaf alone is refused)"
    );
    // a certificate from ANOTHER CA does not chain to this one (the control that
    // proves the checks above can fail)
    let foreign_ca = {
        let keypair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Vezha Internal Agent CA");
        params.self_signed(&keypair).unwrap()
    };
    assert!(
        verify_chain(
            &leaf_der,
            foreign_ca.der().as_ref(),
            KeyUsage::client_auth(),
            inside
        )
        .is_err(),
        "a CA with the same name but another key does not verify the certificate"
    );

    // --- the key belongs to the certificate; no key material in the CA chain ---
    let key_pem = String::from_utf8(mint.client_key_pem.clone()).expect("a PEM key");
    assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    let keypair = rcgen::KeyPair::from_pem(&key_pem).expect("the key parses");
    assert_eq!(
        keypair.public_key_raw(),
        &leaf.public_key[..],
        "the returned private key is the certificate's key"
    );
    assert!(
        !String::from_utf8_lossy(&mint.ca_chain_pem).contains("PRIVATE KEY"),
        "the CA key is not sent"
    );
    assert!(
        !mint.ca_chain_pem.is_empty()
            && mint
                .client_cert_pem
                .starts_with(b"-----BEGIN CERTIFICATE-----")
    );

    // --- a second mint: the same CA, a new key, serial and identity secret ----
    world.seed_reconnect_otp("s_total", "121212", FUTURE).await;
    let again = enrol_again(&client, world.id("s_total"), "121212").await;
    assert_eq!(again.ca_chain_pem, mint.ca_chain_pem, "the CA is reused");
    assert_ne!(again.serial, mint.serial);
    assert_ne!(again.client_key_pem, mint.client_key_pem);
    assert_ne!(again.identity_secret_hex, mint.identity_secret_hex);
    assert_eq!(world.count("SELECT count(*) FROM ca_credentials").await, 1);

    // --- the snapshot: structure only ---------------------------------------
    let validity_days = (leaf.not_after - leaf.not_before) / 86_400;
    let certificate = format!(
        "Agent certificate minted by Enrollment/MintCert (structure; no PEM, key, serial or time is recorded)\n\n\
         CA\n  subject CN: {}\n  issuer: self-signed\n  version: v{}\n  basic constraints: CA = true, no path length constraint\n  key usage: {}\n  validity: {} days from creation\n  \
         stored in: ca_credentials (id 1; cert and private key in the database)\n\n\
         agent certificate\n  version: v{}\n  subject CN: <server id>\n  SAN: exactly one name, the URI spiffe://vezha/server/<server id> (no DNS, IP or e-mail name)\n  issuer: the CA subject\n  \
         basic constraints: absent (not a CA)\n  key usage: {}\n  extended key usage: clientAuth only\n  signature: ecdsa-with-SHA256\n  \
         validity: {validity_days} days from now\n  serial: 16 random bytes (response: 32 hex chars), equal to the response serial\n  response window == certificate window: yes\n\n\
         verification with webpki against the CA as the only trust anchor (webpki does not check keyUsage: those bits above rest on the DER reader of the test; it does check the extended key usage)\n  client auth, inside the window: ok\n  client auth REQUIRED-present: ok\n  \
         as a TLS server certificate: refused\n  before not_before (also before the CA window) / after not_after (inside the CA window: isolates the leaf): refused\n  against another CA with the same name: refused\n\n\
         response\n  key: PKCS#8 private key of the certificate (the CA key is not sent)\n  identity secret: 64 hex chars, rotated on every mint (second mint differs)\n  CA reused by the second mint: yes",
        ca.subject_cn,
        ca.version,
        ca.key_usage.join(", "),
        ca_days,
        leaf.version,
        leaf.key_usage.join(", "),
    );
    record("enrollment_certificate", &certificate);

    // --- the rows ------------------------------------------------------------
    let row = world
        .db
        .query_one(
            "SELECT name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode, agent_version,
                    (identity_secret IS NOT NULL) AS has_secret, octet_length(identity_secret) AS secret_len,
                    last_ip IS NULL AS no_ip, last_seen_at IS NULL AS never_seen, has_gui
               FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("the server row");
    let licence = world
        .db
        .query_one(
            "SELECT l.level, l.duration_months, (l.end_date - l.start_date) AS days, l.start_date = CURRENT_DATE AS starts_today,
                    l.is_active, l.customer_id = $2 AS for_owner, l.created_by_user_id = $2 AS by_owner,
                    a.activates_at = CURRENT_DATE AS assigned_today, a.deactivated_at IS NULL AS assignment_open
               FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id WHERE a.server_id = $1",
            &[&server, &owner],
        )
        .await
        .expect("the trial licence");
    let join_otp_left = world
        .count(&format!(
            "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{cluster}'"
        ))
        .await;
    let unified_left = world
        .count(&format!(
            "SELECT count(*) FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{cluster}'"
        ))
        .await;
    // VEZHA-226: the web route's OTP mint writes its own `JoinOtpGenerate` row, which `probe`
    // counts with everything else; the line below is about the ENROLMENT (JoinWithOtp, MintCert),
    // so that row is taken out of it.
    let mint_audit_rows = world
        .count(&format!(
            "SELECT count(*) FROM audit_log WHERE cluster_id = '{cluster}' AND action = 'JoinOtpGenerate'"
        ))
        .await;
    let rows = format!(
        "Rows after OTP (web API route) -> JoinWithOtp -> MintCert, read from the database\n\n\
         servers row\n  name = hostname = {:?} (what the agent said), os = {:?}, pinned_ip = {:?}\n  platform_paused = {}, ingest_mode = {}, ip_stick_mode = {}\n  \
         agent_version = {:?}, last_ip null: {}, last_seen_at null: {}, has_gui = {:?}\n  identity_secret: set = {} ({} bytes, written by MintCert, not by JoinWithOtp)\n\n\
         trial licence (JoinWithOtp -> issue_trial_license)\n  level = {}, duration_months = {}, {} days, starts today: {}, active: {}\n  \
         customer and creator = the cluster owner: {} / {}\n  assignment activates today: {}, open: {}\n\n\
         OTP rows\n  cluster_join_otps row for the cluster: consumed ({} left)\n  unified `otps` row (written by the web route too): consumed by the same statement ({} left)\n\n\
         counts for the cluster (join + mint)\n  {}\n  audit_log rows written by the enrollment: {} ({})\n",
        row.get::<_, String>("name"),
        row.get::<_, String>("os"),
        row.get::<_, String>("pinned_ip"),
        row.get::<_, bool>("platform_paused"),
        row.get::<_, String>("ingest_mode"),
        row.get::<_, bool>("ip_stick_mode"),
        row.get::<_, Option<String>>("agent_version"),
        row.get::<_, bool>("no_ip"),
        row.get::<_, bool>("never_seen"),
        row.get::<_, Option<bool>>("has_gui"),
        row.get::<_, bool>("has_secret"),
        row.get::<_, i32>("secret_len"),
        licence.get::<_, String>("level"),
        licence.get::<_, i32>("duration_months"),
        licence.get::<_, i32>("days"),
        licence.get::<_, bool>("starts_today"),
        licence.get::<_, bool>("is_active"),
        licence.get::<_, bool>("for_owner"),
        licence.get::<_, bool>("by_owner"),
        licence.get::<_, bool>("assigned_today"),
        licence.get::<_, bool>("assignment_open"),
        join_otp_left,
        unified_left,
        probe_delta(&before, &after),
        after.audit - before.audit - mint_audit_rows,
        enrolment_actions,
    );
    record("enrollment_persisted_rows", &rows);
    assert_eq!(join_otp_left, 0);
    assert_eq!(
        unified_left, 0,
        "VEZHA-167: the unified row is consumed too"
    );
    assert_eq!(
        after.audit - before.audit - mint_audit_rows,
        2,
        "VEZHA-167: one row for the join and one for the mint"
    );
}

async fn enrol_again(client: &EnrollmentClient, server: Uuid, otp: &str) -> grpc::MintCertResponse {
    let reconnect = client
        .reconnect_with_otp(reconnect_request(server, otp))
        .await
        .expect("reconnect");
    client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: reconnect.bootstrap_token,
            ..Default::default()
        })
        .await
        .expect("mint again")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_enrollment_error_messages_tell_an_attacker_nothing_about_which_check_failed() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    let mut lines: Vec<String> = Vec::new();
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut note = |group: &str, label: &str, status: &tonic::Status| {
        groups
            .entry(format!("{group}: {}", status_text(status)))
            .or_default()
            .push(label.to_string());
    };

    // JoinWithOtp: five different reasons, one answer
    world.seed_join_otp("c_other", "444444", FUTURE).await;
    for (label, seed, cluster, otp) in [
        ("wrong OTP", Some(("222222", FUTURE)), main, "222223"),
        ("no OTP outstanding", None, main, "222222"),
        (
            "OTP of another cluster",
            Some(("222222", FUTURE)),
            main,
            "444444",
        ),
        (
            "expired OTP",
            Some(("222222", "NOW() - interval '1 second'")),
            main,
            "222222",
        ),
        (
            "cluster does not exist",
            Some(("222222", FUTURE)),
            Uuid::new_v4(),
            "222222",
        ),
    ] {
        if let Some((code, expires)) = seed {
            world.seed_join_otp("c_main", code, expires).await;
        } else {
            world
                .exec(&format!(
                    "DELETE FROM cluster_join_otps WHERE cluster_id = '{main}'"
                ))
                .await;
        }
        let status = client
            .join_with_otp(join_request(cluster, otp))
            .await
            .expect_err("every one of these is refused");
        note("JoinWithOtp", label, &status);
    }
    // ReconnectWithOtp: the same
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    for (label, server, otp) in [
        ("wrong OTP", total, "111112"),
        ("unknown server", Uuid::new_v4(), "111111"),
        ("OTP of another server", world.id("s_360"), "111111"),
    ] {
        let status = client
            .reconnect_with_otp(reconnect_request(server, otp))
            .await
            .expect_err("refused");
        note("ReconnectWithOtp", label, &status);
    }
    world.exec(&format!("UPDATE server_reconnect_otps SET expires_at = NOW() - interval '1 second' WHERE server_id = '{total}'")).await;
    let status = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("expired");
    note("ReconnectWithOtp", "expired OTP", &status);
    // MintCert: the same
    for (label, token) in [
        ("empty token", String::new()),
        (
            "random token",
            format!("{}:{}", Uuid::new_v4(), Uuid::new_v4().simple()),
        ),
        (
            "real server id, random suffix",
            format!("{total}:{}", Uuid::new_v4().simple()),
        ),
    ] {
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: token,
                ..Default::default()
            })
            .await
            .expect_err("refused");
        note("MintCert", label, &status);
    }
    let mut distinct_per_method: BTreeMap<&str, usize> = BTreeMap::new();
    for (key, labels) in &groups {
        lines.push(format!("{key}\n    <- {}", labels.join(", ")));
        let method = key.split(':').next().unwrap();
        *distinct_per_method.entry(method).or_default() += 1;
    }
    for (method, distinct) in &distinct_per_method {
        assert_eq!(*distinct, 1, "{method} must answer every refusal alike");
    }
    let text = format!(
        "What an attacker without a valid code learns from the Enrollment error messages\n\
         (one line per distinct answer, with every probe that produced it). The answers are\n\
         IDENTICAL for a wrong code, an unknown cluster / server, an expired code and a code\n\
         of another subject, so the three methods do not leak which part was wrong. A\n\
         malformed UUID is the one difference (InvalidArgument 0x000C000C), and it tells\n\
         only that the string is not a UUID.\n\n{}\n\n\
         MintCert after a VALID token only: a deleted server's tokens went with it (VEZHA-168), so the token is refused like any other (see the mint matrix).",
        lines.join("\n")
    );
    record("enrollment_error_oracle", &world.norm().text(&text));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn five_wrong_guesses_lock_a_join_and_a_reconnect_code_and_the_right_code_is_then_refused() {
    // (VEZHA-165) Was `otp_guessing_has_no_attempt_limit_and_the_right_code_still_works_afterwards`,
    // which pinned that 600 wrong join guesses and 300 wrong reconnect guesses left the code
    // valid and the right code still enrolled / reconnected. A code now takes five guesses;
    // after that it is locked, and the right code is refused like any wrong one.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let servers_before = world
        .count(&format!(
            "SELECT count(*) FROM servers WHERE cluster_id = '{main}'"
        ))
        .await;
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    // 600 wrong guesses in a row, from one client, on one connection: every one is the
    // same ordinary NotFound (the answer never says that the code is locked)
    for guess in 100_000..100_600 {
        let status = client
            .join_with_otp(join_request(main, &guess.to_string()))
            .await
            .expect_err("a wrong code");
        assert_eq!(status_text(&status), JOIN_REFUSAL);
    }
    // ... and the right code is refused with the same answer: the code is locked
    let refused = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the right code after 600 wrong guesses must be refused");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE cluster_id = '{main}'"
            ))
            .await,
        servers_before,
        "no server was enrolled"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{main}'"
            ))
            .await,
        1,
        "the locked code stays stored until a new one replaces it"
    );
    assert_eq!(
        world.join_attempts("c_main").await,
        5,
        "only five of the 601 attempts were counted; the rest never reached the comparison"
    );

    // the same for reconnect codes (300 guesses)
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    for guess in 200_000..200_300 {
        let status = client
            .reconnect_with_otp(reconnect_request(total, &guess.to_string()))
            .await
            .expect_err("a wrong code");
        assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    }
    let refused = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("the right reconnect code after 300 wrong guesses must be refused");
    assert_eq!(status_text(&refused), RECONNECT_REFUSAL);
    assert_eq!(world.reconnect_attempts("s_total").await, 5);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{total}'"
            ))
            .await,
        1
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_right_code_still_redeems_up_to_the_fifth_attempt_and_is_then_consumed() {
    // (VEZHA-165) The limit must not get in the way of a legitimate agent that mistypes
    // the code: four wrong guesses and then the right one (the fifth attempt) still
    // enrol / reconnect, and redeeming consumes the code as before.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    for guess in ["000001", "000002", "000003", "000004"] {
        let status = client
            .join_with_otp(join_request(main, guess))
            .await
            .expect_err("a wrong code");
        assert_eq!(status_text(&status), JOIN_REFUSAL);
    }
    assert_eq!(world.join_attempts("c_main").await, 4);
    let joined = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the right code as the fifth attempt still enrols");
    assert!(!joined.server_id.is_empty());
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM cluster_join_otps WHERE cluster_id = '{main}'"
            ))
            .await,
        0,
        "a redeemed code is deleted, count and all"
    );
    let again = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the same code again");
    assert_eq!(status_text(&again), JOIN_REFUSAL);

    // reconnect: two wrong guesses, then the right code reconnects and a certificate is minted
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    for guess in ["000001", "000002"] {
        let status = client
            .reconnect_with_otp(reconnect_request(total, guess))
            .await
            .expect_err("a wrong code");
        assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    }
    let minted = enrol_again(&client, total, "111111").await;
    assert!(!minted.identity_secret_hex.is_empty());
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{total}'"
            ))
            .await,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn twenty_four_parallel_wrong_guesses_count_exactly_five_and_the_right_code_stays_locked() {
    // (VEZHA-165) 24 guesses in flight at once through the Enrollment service, for a join
    // and for a reconnect code, then the right code. The service reaches the database over
    // one shared connection, so the exact limit across separate connections (what another
    // replica does) is proved in `enrolment_otp_tests`.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    let guesses: Vec<String> = (0..24).map(|n| format!("{:06}", 100_000 + n)).collect();
    let tasks: Vec<_> = guesses
        .iter()
        .map(|guess| {
            let (client, guess) = (client.clone(), guess.clone());
            tokio::spawn(async move {
                let join = client.join_with_otp(join_request(main, &guess)).await;
                let reconnect = client
                    .reconnect_with_otp(reconnect_request(total, &guess))
                    .await;
                (join, reconnect)
            })
        })
        .collect();
    for task in tasks {
        let (join, reconnect) = task.await.expect("the guess task");
        assert_eq!(
            status_text(&join.expect_err("a wrong join code")),
            JOIN_REFUSAL
        );
        assert_eq!(
            status_text(&reconnect.expect_err("a wrong reconnect code")),
            RECONNECT_REFUSAL
        );
    }
    let right_join = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the right join code stays locked");
    assert_eq!(status_text(&right_join), JOIN_REFUSAL);
    let right_reconnect = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("the right reconnect code stays locked");
    assert_eq!(status_text(&right_reconnect), RECONNECT_REFUSAL);
    assert_eq!(
        world.join_attempts("c_main").await,
        5,
        "exactly five of 25 join attempts were counted"
    );
    assert_eq!(
        world.reconnect_attempts("s_total").await,
        5,
        "exactly five of 25 reconnect attempts were counted"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_expired_code_costs_no_attempt_and_an_unknown_subject_counts_nothing_and_creates_no_row()
{
    // (VEZHA-165) Nothing is counted on a code that is not valid, and a guess at a cluster
    // or server that has no code writes nothing at all: a guesser cannot create rows.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");
    // an expired join code: wrong guesses and the right one are refused, none is counted
    world
        .seed_join_otp("c_main", "222222", "NOW() - interval '1 second'")
        .await;
    for guess in [
        "000001", "000002", "000003", "000004", "000005", "000006", "222222",
    ] {
        let status = client
            .join_with_otp(join_request(main, guess))
            .await
            .expect_err("an expired code");
        assert_eq!(status_text(&status), JOIN_REFUSAL);
    }
    assert_eq!(world.join_attempts("c_main").await, 0);
    // a code that has two guesses and then expires keeps its count (nothing more is taken)
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    for guess in ["000001", "000002"] {
        client
            .join_with_otp(join_request(main, guess))
            .await
            .expect_err("wrong");
    }
    world
        .exec(&format!(
            "UPDATE cluster_join_otps SET expires_at = NOW() - interval '1 second' WHERE cluster_id = '{main}'"
        ))
        .await;
    for guess in ["000003", "000004", "222222"] {
        client
            .join_with_otp(join_request(main, guess))
            .await
            .expect_err("expired");
    }
    assert_eq!(world.join_attempts("c_main").await, 2);
    // the same for reconnect
    world
        .seed_reconnect_otp("s_total", "111111", "NOW() - interval '1 second'")
        .await;
    for guess in [
        "000001", "000002", "000003", "000004", "000005", "000006", "111111",
    ] {
        let status = client
            .reconnect_with_otp(reconnect_request(total, guess))
            .await
            .expect_err("an expired code");
        assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    }
    assert_eq!(world.reconnect_attempts("s_total").await, 0);

    // unknown cluster / server, and a real one with no code: no row is created, in either table
    world
        .exec(&format!(
            "DELETE FROM cluster_join_otps WHERE cluster_id = '{main}';
             DELETE FROM server_reconnect_otps WHERE server_id = '{total}'"
        ))
        .await;
    let rows = |table: &'static str| {
        let world = &world;
        async move { world.count(&format!("SELECT count(*) FROM {table}")).await }
    };
    let (join_rows, reconnect_rows, unified_rows) = (
        rows("cluster_join_otps").await,
        rows("server_reconnect_otps").await,
        rows("otps").await,
    );
    for cluster in [Uuid::new_v4(), world.id("c_other"), main] {
        for guess in ["000001", "000002", "000003", "000004", "000005", "000006"] {
            let status = client
                .join_with_otp(join_request(cluster, guess))
                .await
                .expect_err("no code for this cluster");
            assert_eq!(status_text(&status), JOIN_REFUSAL);
        }
    }
    for server in [Uuid::new_v4(), world.id("s_360"), total] {
        for guess in ["000001", "000002", "000003", "000004", "000005", "000006"] {
            let status = client
                .reconnect_with_otp(reconnect_request(server, guess))
                .await
                .expect_err("no code for this server");
            assert_eq!(status_text(&status), RECONNECT_REFUSAL);
        }
    }
    assert_eq!(rows("cluster_join_otps").await, join_rows);
    assert_eq!(rows("server_reconnect_otps").await, reconnect_rows);
    assert_eq!(
        rows("otps").await,
        unified_rows,
        "a guess writes no row anywhere"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_new_mint_resets_the_count_and_unlocks_a_locked_cluster_or_server() {
    // (VEZHA-165) The lock belongs to the stored CODE: the production routes that mint a
    // code (`generate_join_otp`, `generate_reconnect_otp`) replace it with a count of zero,
    // so an Admin unlocks enrolment by asking for a new code.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");

    // (VEZHA-233: the minted code is 12 characters and takes 1000 guesses; 999 of them are
    // set directly, the 1000th is a real wrong guess that uses the code up.)
    let first = world.http_join_otp("c_main").await;
    world
        .exec(&format!(
            "UPDATE cluster_join_otps SET attempts = 999 WHERE cluster_id = '{main}'"
        ))
        .await;
    client
        .join_with_otp(join_request(main, "000001"))
        .await
        .expect_err("a wrong code");
    let locked = client
        .join_with_otp(join_request(main, &first))
        .await
        .expect_err("the minted code is locked after its 1000 guesses");
    assert_eq!(status_text(&locked), JOIN_REFUSAL);
    assert_eq!(world.join_attempts("c_main").await, 1000);
    // the unified row is told apart from the legacy one: poison its count to see it reset
    world
        .exec(&format!(
            "UPDATE otps SET attempts = 3 WHERE otp_type = 'cluster_join' AND subject_id = '{main}'"
        ))
        .await;
    let second = world.http_join_otp("c_main").await;
    assert_eq!(
        world.join_attempts("c_main").await,
        0,
        "a new code starts at zero"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT attempts::bigint FROM otps WHERE otp_type = 'cluster_join' AND subject_id = '{main}'"
            ))
            .await,
        0,
        "the unified row is re-armed as well"
    );
    if second == first {
        // a 1 in 900 000 draw: the point is the reset, not the value
        eprintln!("the new join code equals the old one");
    }
    let joined = client
        .join_with_otp(join_request(main, &second))
        .await
        .expect("the new code unlocks enrolment");
    assert!(!joined.server_id.is_empty());

    let first = world.http_reconnect_otp("c_main", total).await;
    world
        .exec(&format!(
            "UPDATE server_reconnect_otps SET attempts = 999 WHERE server_id = '{total}'"
        ))
        .await;
    client
        .reconnect_with_otp(reconnect_request(total, "000001"))
        .await
        .expect_err("a wrong code");
    let locked = client
        .reconnect_with_otp(reconnect_request(total, &first))
        .await
        .expect_err("the minted reconnect code is locked");
    assert_eq!(status_text(&locked), RECONNECT_REFUSAL);
    assert_eq!(world.reconnect_attempts("s_total").await, 1000);
    world
        .exec(&format!(
            "UPDATE otps SET attempts = 3 WHERE otp_type = 'server_reconnect' AND subject_id = '{total}'"
        ))
        .await;
    let second = world.http_reconnect_otp("c_main", total).await;
    assert_eq!(world.reconnect_attempts("s_total").await, 0);
    assert_eq!(
        world
            .count(&format!(
                "SELECT attempts::bigint FROM otps WHERE otp_type = 'server_reconnect' AND subject_id = '{total}'"
            ))
            .await,
        0
    );
    enrol_again(&client, total, &second).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_locked_code_is_refused_exactly_like_a_wrong_an_expired_and_an_unknown_one() {
    // (VEZHA-165) No oracle: for join and for reconnect the answer to a wrong code, an
    // expired code, a cluster / server that does not exist, a code of another subject and a
    // LOCKED code (right or wrong) is the same status, message, details and metadata.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let total = world.id("s_total");

    let mut join: Vec<(&str, tonic::Status)> = Vec::new();
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    join.push((
        "wrong",
        client
            .join_with_otp(join_request(main, "222223"))
            .await
            .expect_err("wrong"),
    ));
    world
        .seed_join_otp("c_main", "222222", "NOW() - interval '1 second'")
        .await;
    join.push((
        "expired",
        client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err("expired"),
    ));
    join.push((
        "unknown cluster",
        client
            .join_with_otp(join_request(Uuid::new_v4(), "222222"))
            .await
            .expect_err("unknown"),
    ));
    world.seed_join_otp("c_other", "444444", FUTURE).await;
    join.push((
        "code of another cluster",
        client
            .join_with_otp(join_request(main, "444444"))
            .await
            .expect_err("another cluster's code"),
    ));
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    for guess in 1..=5 {
        client
            .join_with_otp(join_request(main, &format!("{guess:06}")))
            .await
            .expect_err("wrong");
    }
    join.push((
        "locked, right code",
        client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err("locked"),
    ));
    join.push((
        "locked, wrong code",
        client
            .join_with_otp(join_request(main, "999999"))
            .await
            .expect_err("locked"),
    ));
    for (label, status) in &join {
        assert_eq!(status_text(status), JOIN_REFUSAL, "join: {label}");
        assert!(
            same_refusal(status, &join[0].1),
            "join: `{label}` differs from `wrong`: {status:?} vs {:?}",
            join[0].1
        );
    }

    let mut reconnect: Vec<(&str, tonic::Status)> = Vec::new();
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    reconnect.push((
        "wrong",
        client
            .reconnect_with_otp(reconnect_request(total, "111112"))
            .await
            .expect_err("wrong"),
    ));
    world
        .seed_reconnect_otp("s_total", "111111", "NOW() - interval '1 second'")
        .await;
    reconnect.push((
        "expired",
        client
            .reconnect_with_otp(reconnect_request(total, "111111"))
            .await
            .expect_err("expired"),
    ));
    reconnect.push((
        "unknown server",
        client
            .reconnect_with_otp(reconnect_request(Uuid::new_v4(), "111111"))
            .await
            .expect_err("unknown"),
    ));
    world.seed_reconnect_otp("s_360", "777777", FUTURE).await;
    reconnect.push((
        "code of another server",
        client
            .reconnect_with_otp(reconnect_request(total, "777777"))
            .await
            .expect_err("another server's code"),
    ));
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    for guess in 1..=5 {
        client
            .reconnect_with_otp(reconnect_request(total, &format!("{guess:06}")))
            .await
            .expect_err("wrong");
    }
    reconnect.push((
        "locked, right code",
        client
            .reconnect_with_otp(reconnect_request(total, "111111"))
            .await
            .expect_err("locked"),
    ));
    reconnect.push((
        "locked, wrong code",
        client
            .reconnect_with_otp(reconnect_request(total, "999999"))
            .await
            .expect_err("locked"),
    ));
    for (label, status) in &reconnect {
        assert_eq!(status_text(status), RECONNECT_REFUSAL, "reconnect: {label}");
        assert!(
            same_refusal(status, &reconnect[0].1),
            "reconnect: `{label}` differs from `wrong`: {status:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn one_codes_lock_does_not_touch_another_clusters_or_servers_code() {
    // (VEZHA-165) The count belongs to one stored code: locking the code of c_main leaves
    // c_other's code (even the same digits) and its count alone, and the same for servers.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let (main, other) = (world.id("c_main"), world.id("c_other"));
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    world.seed_join_otp("c_other", "222222", FUTURE).await;
    for guess in 1..=5 {
        client
            .join_with_otp(join_request(main, &format!("{guess:06}")))
            .await
            .expect_err("wrong");
    }
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("main is locked");
    assert_eq!(world.join_attempts("c_main").await, 5);
    assert_eq!(world.join_attempts("c_other").await, 0);
    client
        .join_with_otp(join_request(other, "000001"))
        .await
        .expect_err("a wrong guess at the other cluster");
    assert_eq!(world.join_attempts("c_other").await, 1);
    assert_eq!(world.join_attempts("c_main").await, 5);
    let joined = client
        .join_with_otp(join_request(other, "222222"))
        .await
        .expect("the other cluster's code, with the same digits, still enrols");
    assert!(!joined.server_id.is_empty());

    let (total, s360) = (world.id("s_total"), world.id("s_360"));
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    world.seed_reconnect_otp("s_360", "111111", FUTURE).await;
    for guess in 1..=5 {
        client
            .reconnect_with_otp(reconnect_request(total, &format!("{guess:06}")))
            .await
            .expect_err("wrong");
    }
    client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("s_total is locked");
    assert_eq!(world.reconnect_attempts("s_total").await, 5);
    assert_eq!(world.reconnect_attempts("s_360").await, 0);
    enrol_again(&client, s360, "111111").await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_schema_script_adds_the_attempts_column_to_existing_enrolment_code_tables() {
    // (VEZHA-165) There is no migration framework: the schema script runs at every start of
    // every mode, so it must add the column to tables that already hold rows, and be safe
    // to run again; an old code starts with no guesses taken.
    let world = World::create().await;
    world
        .exec(
            "ALTER TABLE cluster_join_otps DROP COLUMN IF EXISTS attempts;
             ALTER TABLE server_reconnect_otps DROP COLUMN IF EXISTS attempts;",
        )
        .await;
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    for _ in 0..2 {
        world.exec(super::BUSINESS_SCHEMA_SQL).await;
    }
    assert_eq!(world.join_attempts("c_main").await, 0);
    assert_eq!(world.reconnect_attempts("s_total").await, 0);
    for table in ["cluster_join_otps", "server_reconnect_otps"] {
        let definition = world
            .text(&format!(
                "SELECT is_nullable || ' ' || data_type || ' ' || column_default FROM information_schema.columns \
                 WHERE table_name = '{table}' AND column_name = 'attempts'"
            ))
            .await;
        assert_eq!(definition, "NO integer 0", "{table}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_customer_gets_one_free_trial_only_whatever_the_joins_and_the_deletions() {
    // VEZHA-164 (flipped from `every_join_issues_a_free_thirty_day_total_licence_and_nothing_
    // limits_the_servers`, which pinned 13 free licences): the 30-day Total trial is minted
    // once per customer, for the first server; later joins create the server and no licence,
    // deleting servers (or the trial itself) never gives a new one, and another customer gets
    // its own.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    let cluster = "c_reject";
    let trials = |owner: Uuid| {
        format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial")
    };
    let all_licences =
        |owner: Uuid| format!("SELECT count(*) FROM licenses WHERE customer_id = '{owner}'");
    let licences_before = world.count(&all_licences(owner)).await;
    // the first join: the trial, bound to that one server
    world.seed_join_otp(cluster, "333333", FUTURE).await;
    let first = client
        .join_with_otp(join_request(world.id(cluster), "333333"))
        .await
        .expect("the first join")
        .server_id;
    assert_eq!(
        world.count(&trials(owner)).await,
        1,
        "the first join mints the trial"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM licenses l JOIN server_license_assignments a ON a.license_id = l.id \
                 WHERE l.customer_id = '{owner}' AND l.is_trial AND l.level = 'Total' AND l.duration_months = 1 \
                   AND l.end_date - l.start_date = 30 AND l.created_by_user_id = '{owner}' \
                   AND a.server_id = '{first}' AND a.deactivated_at IS NULL"
            ))
            .await,
        1,
        "a 30-day Total trial created by the owner, assigned to the first server and to it only"
    );
    // eleven more joins: servers, no licence
    let mut later = Vec::new();
    for round in 0..11 {
        world.seed_join_otp(cluster, "333333", FUTURE).await;
        let response = client
            .join_with_otp(join_request(world.id(cluster), "333333"))
            .await
            .unwrap_or_else(|e| panic!("join {round}: {e}"));
        later.push(response.server_id);
    }
    assert_eq!(
        world.count(&all_licences(owner)).await - licences_before,
        1,
        "later joins mint no licence"
    );
    for id in &later {
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM server_license_assignments WHERE server_id = '{id}'"
                ))
                .await,
            0,
            "a later server is unlicensed until an admin issues a licence"
        );
        assert_eq!(
            world
                .count(&format!("SELECT count(*) FROM servers WHERE id = '{id}'"))
                .await,
            1,
            "and it exists"
        );
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM audit_log WHERE action = 'AgentEnroll' AND resource_id = '{id}'"
                ))
                .await,
            1,
            "and its enrolment is audited like any other"
        );
    }
    // every server is deleted, the trial too (soft delete, the licence delete route's way):
    // the next join still gets none
    for id in later.iter().chain(std::iter::once(&first)) {
        world
            .exec(&format!("DELETE FROM servers WHERE id = '{id}'"))
            .await;
    }
    world
        .exec(&format!(
            "UPDATE licenses SET deleted_at = NOW() WHERE customer_id = '{owner}' AND is_trial"
        ))
        .await;
    world.seed_join_otp(cluster, "333333", FUTURE).await;
    let after_deletion = client
        .join_with_otp(join_request(world.id(cluster), "333333"))
        .await
        .expect("a join after every server and the trial were deleted")
        .server_id;
    assert_eq!(
        world.count(&trials(owner)).await,
        1,
        "deleting the servers or the trial gives no new trial"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{after_deletion}'"
            ))
            .await,
        0,
        "the new server is unlicensed"
    );
    // a second customer gets a trial of its own
    let other = world.id("owner_ignore");
    world.seed_join_otp("c_ignore", "444444", FUTURE).await;
    client
        .join_with_otp(join_request(world.id("c_ignore"), "444444"))
        .await
        .expect("the other customer's first join");
    assert_eq!(
        world.count(&trials(other)).await,
        1,
        "another customer, its own trial"
    );
    // and a reconnect join mints nothing and touches no licence
    let total = world
        .count("SELECT count(*) FROM licenses WHERE is_trial")
        .await;
    world.seed_reconnect_otp("s_total", "555555", FUTURE).await;
    client
        .reconnect_with_otp(reconnect_request(world.id("s_total"), "555555"))
        .await
        .expect("a reconnect join");
    assert_eq!(
        world
            .count("SELECT count(*) FROM licenses WHERE is_trial")
            .await,
        total,
        "a reconnect mints no trial"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_first_joins_of_one_customer_mint_exactly_one_trial() {
    // VEZHA-164: eight clusters of one customer, a code each, joined at the same moment through
    // four replicas (four connections): whatever the scheduling, all eight servers exist, ONE
    // trial exists, and nobody fails.
    let world = World::create().await;
    let owner = world.id("owner_geo2");
    let mut replicas = Vec::new();
    for n in 0..4 {
        replicas.push(replica_on_own_pool(&world, &format!("trial-replica-{n}"), None).await);
    }
    for round in 0..3 {
        world
            .exec(&format!(
                "DELETE FROM licenses WHERE customer_id = '{owner}' AND is_trial;
                 DELETE FROM clusters WHERE name LIKE 'race-%'"
            ))
            .await;
        let mut clusters = Vec::new();
        for n in 0..8 {
            let cluster = Uuid::new_v4();
            world
                .exec(&format!(
                    "INSERT INTO clusters (id, owner_id, name, offline_threshold_seconds) VALUES ('{cluster}', '{owner}', 'race-{n}', 300);
                     INSERT INTO cluster_join_otps (cluster_id, otp, expires_at) VALUES ('{cluster}', '777777', {FUTURE});
                     INSERT INTO otps (otp_type, subject_id, otp, expires_at) VALUES ('cluster_join', '{cluster}', '777777', {FUTURE});"
                ))
                .await;
            clusters.push(cluster);
        }
        let mut racers = Vec::new();
        for (n, cluster) in clusters.iter().copied().enumerate() {
            let client = replicas[n % 4].client().await;
            racers.push(tokio::spawn(async move {
                client.join_with_otp(join_request(cluster, "777777")).await
            }));
        }
        let results = join_with_progress("a trial racer", racers, NO_PROGRESS, PROGRESS_CAP).await;
        assert_eq!(results.len(), 8, "round {round}");
        for result in &results {
            assert!(result.is_ok(), "round {round}: a join failed: {result:?}");
        }
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
                ))
                .await,
            1,
            "round {round}: eight parallel first joins of one customer mint one trial"
        );
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM servers s JOIN clusters c ON c.id = s.cluster_id WHERE c.owner_id = '{owner}' AND c.name LIKE 'race-%'"
                ))
                .await,
            8,
            "round {round}: all eight servers exist"
        );
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id WHERE l.customer_id = '{owner}' AND l.is_trial"
                ))
                .await,
            1,
            "round {round}: the trial is bound to one server"
        );
        assert_eq!(
            world
                .count("SELECT count(*) FROM audit_log WHERE action = 'AgentEnroll' AND cluster_id IN (SELECT id FROM clusters WHERE name LIKE 'race-%')")
                .await,
            8,
            "round {round}: eight enrolments audited"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors() {
    // VEZHA-164, the index backstop forced: another transaction holds an UNCOMMITTED trial of the
    // customer, so the join's NOT EXISTS (which sees committed rows only) passes and its licence
    // insert meets the held row in the unique index. It waits for that transaction, and when it
    // commits the join finishes WITHOUT a trial: no error, the server and its audit row exist.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_ignore");
    world.seed_join_otp("c_ignore", "888888", FUTURE).await;
    // the holder of the uncommitted trial is a session of its own: the world's session is the one
    // that watches the lock below (a session inside a transaction would read one stale snapshot
    // of `pg_stat_activity` for as long as the transaction lasts)
    let holder = connect_postgres(
        world.app.db.as_ref().unwrap().url(),
        "uncommitted-trial-holder",
    )
    .await
    .expect("a holder connection");
    holder
        .batch_execute(&format!(
            "BEGIN;
             INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_trial)
               VALUES (gen_random_uuid(), '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}', TRUE);"
        ))
        .await
        .expect("hold an uncommitted trial");
    let cluster = world.id("c_ignore");
    let join = tokio::spawn({
        let client = client.clone();
        async move { client.join_with_otp(join_request(cluster, "888888")).await }
    });
    // deterministic: the join's statement is queued behind the held trial (no fixed sleep)
    wait_for_the_redeem_to_wait(&world).await;
    assert!(
        !join.is_finished(),
        "the join waits for the transaction that holds the trial"
    );
    holder.batch_execute("COMMIT").await.expect("commit");
    let response = join
        .await
        .expect("the join task")
        .expect("the loser of the race does not fail");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM licenses WHERE customer_id = '{owner}' AND is_trial"
            ))
            .await,
        1,
        "one trial: the one that won"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments WHERE server_id = '{}'",
                response.server_id
            ))
            .await,
        0,
        "the loser's server has no licence"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM audit_log WHERE action = 'AgentEnroll' AND resource_id = '{}'",
                response.server_id
            ))
            .await,
        1,
        "its enrolment is audited"
    );
    // the index itself: a second trial of one customer cannot be written by any other path
    let second = world
        .db
        .batch_execute(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_trial)
               VALUES (gen_random_uuid(), '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}', TRUE)"
        ))
        .await
        .expect_err("a second trial of one customer is refused by the index");
    assert_eq!(second.code().map(|c| c.code()), Some("23505"));
    // an admin's licence (not a trial) is never limited
    world
        .exec(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
               VALUES (gen_random_uuid(), '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}')"
        ))
        .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_trial_licence_cannot_be_attached_to_a_second_server_while_the_first_holds_it() {
    // VEZHA-164: the trial is bound to ONE server. The attach of the web route (the `Licences` port's `assign`, VEZHA-29 S-RAW-11: this test
    // ran the statement `ASSIGN_LICENSE_SQL` itself, 701.1) refuses a held trial for another server like an unknown licence,
    // accepts the same server again, and an ordinary licence is attached to any number of servers.
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let owner = world.id("owner_reject");
    world.seed_join_otp("c_reject", "333333", FUTURE).await;
    let first = client
        .join_with_otp(join_request(world.id("c_reject"), "333333"))
        .await
        .expect("the first join")
        .server_id;
    let first: Uuid = first.parse().expect("a server id");
    let trial: Uuid = world
        .text(&format!(
            "SELECT id::text FROM licenses WHERE customer_id = '{owner}' AND is_trial"
        ))
        .await
        .parse()
        .expect("the trial's id");
    let other = world.id("s_total");
    let attach = |server: Uuid, licence: Uuid| {
        let ports = world.app.state.ports.clone();
        async move {
            matches!(
                ports
                    .licences
                    .assign(&vezha_application::licences::AssignLicence {
                        server_id: server,
                        licence_id: licence,
                        assignment_id: Uuid::new_v4(),
                        caller: owner,
                        ip: Some("127.0.0.1".to_string()),
                    })
                    .await
                    .expect("the attach"),
                vezha_application::licences::AssignOutcome::Assigned(_)
            )
        }
    };
    assert!(
        !attach(other, trial).await,
        "a second server cannot take the held trial"
    );
    assert!(
        attach(first, trial).await,
        "the server that holds it can be attached again"
    );
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_license_assignments WHERE license_id = '{trial}' AND server_id = '{other}'"
            ))
            .await,
        0,
        "the refused attach wrote nothing"
    );
    // once nobody holds it (the first server is gone) it can be attached to one server again
    world
        .exec(&format!("DELETE FROM servers WHERE id = '{first}'"))
        .await;
    assert!(
        attach(other, trial).await,
        "a trial nobody holds can be attached"
    );
    // an ordinary licence of the customer is not limited
    let ordinary = Uuid::new_v4();
    world
        .exec(&format!(
            "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id)
               VALUES ('{ordinary}', '{owner}', 'Total', CURRENT_DATE, 1, CURRENT_DATE + 30, '{owner}')"
        ))
        .await;
    assert!(
        attach(other, ordinary).await,
        "an ordinary licence attaches"
    );
    assert!(
        attach(world.id("s_secret"), ordinary).await,
        "and to a second server too"
    );
}

// ---------------------------------------------------------------------------
// VEZHA-166: one join code, one server
//
// The redeem of a join code (spend the code, create the server, issue its trial licence) is ONE
// statement (`grpc_modes::redeem_join_otp`), so exactly one of any number of joins with one code
// wins, through any number of connections and replicas. These tests were the pins of the defect
// (two servers from one code, forced by a table lock; VEZHA-49) and now assert the fix.
// ---------------------------------------------------------------------------

/// One replica of the Enrollment service on a connection of its own (`name` only labels it in
/// `pg_stat_activity`), with the lock-out protection of the caller's when given.
async fn replica_on_own_pool(
    world: &World,
    name: &str,
    guard: Option<Arc<crate::grpc_modes::EnrolmentGuard>>,
) -> Enrollment {
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let pool = crate::PgPool::new(&url, name)
        .await
        .expect("a pool of its own");
    match guard {
        Some(guard) => {
            Enrollment::start_with_pool_and_guard(&world.app.state, pool, Some(guard)).await
        }
        None => Enrollment::start_with_pool(&world.app.state, pool).await,
    }
}

type JoinResult = Result<grpc::JoinWithOtpResponse, tonic::Status>;

/// Runs one join per `(client, forwarded peer)` at the same moment for `code` of `c_main`, holding
/// every one of them at its first WRITE: a table lock on `servers` is taken first, and the joins
/// are let go only when every one of them is waiting on a lock. In the old code each waited at its
/// own `INSERT INTO servers`, all of them after reading the still-valid code; in the one-statement
/// redeem the first holds the claimed code and waits at the `servers` insert while the others
/// wait for the code's row. Either way every join has passed the code check (and taken its
/// attempt) before the lock is released: the race is forced, not hoped for. Since VEZHA-33 D3 the
/// joins of one owner take the owner's trial lock first, so the joins that come second wait for
/// THAT (`pg_advisory_xact_lock`) behind the first one, which waits at the write; they refuse the
/// spent code when the first one is done.
async fn joins_held_at_the_write(
    world: &World,
    joins: Vec<(EnrollmentClient, Option<&'static str>)>,
    cluster: Uuid,
    code: &'static str,
) -> Vec<JoinResult> {
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let locker = connect_postgres(&url, "table-locker")
        .await
        .expect("a lock connection");
    locker
        .batch_execute("BEGIN; LOCK TABLE servers IN ACCESS EXCLUSIVE MODE;")
        .await
        .expect("take the table lock");
    let total = joins.len() as i64;
    let tasks: Vec<_> = joins
        .into_iter()
        .map(|(client, peer)| {
            tokio::spawn(async move {
                match peer {
                    Some(peer) => {
                        client
                            .join_with_otp_via(join_request(cluster, code), peer)
                            .await
                    }
                    None => client.join_with_otp(join_request(cluster, code)).await,
                }
            })
        })
        .collect();
    until_progress(
        "every join to wait on a lock",
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let waiting = world
                .count(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock' \
                     AND (query LIKE 'INSERT INTO servers%' OR query LIKE 'WITH claimed AS%' \
                          OR query LIKE 'SELECT pg_advisory_xact_lock(%')",
                )
                .await;
            if waiting == total {
                Observed::Done(())
            } else {
                Observed::Pending(format!("{waiting} of {total} joins waiting on a lock"))
            }
        },
    )
    .await;
    locker
        .batch_execute("COMMIT")
        .await
        .expect("release the lock");
    join_with_progress("a held join", tasks, NO_PROGRESS, PROGRESS_CAP).await
}

/// What exactly one winner and `n - 1` refusals of a used code look like, and what is left.
async fn assert_one_winner(world: &World, results: &[JoinResult], before: Probe, cluster: Uuid) {
    let wins: Vec<&grpc::JoinWithOtpResponse> =
        results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(
        wins.len(),
        1,
        "exactly ONE join wins with one code: {results:?}"
    );
    for lost in results.iter().filter_map(|r| r.as_ref().err()) {
        assert_eq!(
            status_text(lost),
            JOIN_REFUSAL,
            "a lost race is answered like a used code"
        );
    }
    let after = probe(world, cluster, world.id("owner")).await;
    assert_eq!(after.servers - before.servers, 1, "one server");
    assert_eq!(after.licences - before.licences, 1, "one trial licence");
    assert_eq!(after.assignments - before.assignments, 1, "one assignment");
    assert_eq!(after.join_otps, 0, "the code is spent");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE id = '{}'",
                wins[0].server_id
            ))
            .await,
        1,
        "the winner's server is the one that exists"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_joins_with_one_otp_one_wins_when_their_checks_interleave() {
    // VEZHA-49 forced this race and found TWO servers from one code; VEZHA-166 fixed it. Two
    // replicas (two connections) are held at their first write, after both read the still-valid
    // code, then released together: ONE wins, the other gets the answer of a used code, and the
    // answer is the same, byte for byte, as the one a join gets later with the spent code.
    let world = World::create().await;
    let a = replica_on_own_pool(&world, "replica-a", None).await;
    let b = replica_on_own_pool(&world, "replica-b", None).await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, world.id("owner")).await;

    let results = joins_held_at_the_write(
        &world,
        vec![(a.client().await, None), (b.client().await, None)],
        main,
        "222222",
    )
    .await;
    assert_one_winner(&world, &results, before, main).await;

    let lost = results
        .iter()
        .find_map(|r| r.as_ref().err())
        .expect("the loser");
    let used = a
        .client()
        .await
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the code is spent");
    assert_eq!(
        (
            lost.code(),
            lost.message().to_string(),
            metadata_without_date(lost),
            lost.details().to_vec()
        ),
        (
            used.code(),
            used.message().to_string(),
            metadata_without_date(&used),
            used.details().to_vec()
        ),
        "a lost race and a used code are the same answer on the wire"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_attempt_a_code_gives_can_race_and_one_wins() {
    // five replicas: as many joins as a stored code takes attempts
    // (`ENROLMENT_OTP_MAX_ATTEMPTS`), so ALL of them pass the code check before the first
    // write. One wins.
    let world = World::create().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, world.id("owner")).await;
    let mut replicas = Vec::new();
    let mut joins = Vec::new();
    for n in 0..crate::grpc_modes::ENROLMENT_OTP_MAX_ATTEMPTS {
        let replica = replica_on_own_pool(&world, &format!("replica-{n}"), None).await;
        joins.push((replica.client().await, None));
        replicas.push(replica);
    }
    let results = joins_held_at_the_write(&world, joins, main, "222222").await;
    assert_eq!(results.len(), 5);
    assert_one_winner(&world, &results, before, main).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn eight_concurrent_joins_with_one_otp_create_one_server() {
    // the unforced form, N = 8: on one connection (one Enrollment process) and over four
    // replicas of two joins each; the scheduling decides who wins, never how many do. (A stored
    // code takes five attempts, so three of the eight are refused by the lock whatever
    // happens; the other five race.)
    let world = World::create().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let single = Enrollment::start(&world.app.state).await;
    let single_client = single.client().await;
    let mut replicas = Vec::new();
    for n in 0..4 {
        replicas.push(replica_on_own_pool(&world, &format!("replica-{n}"), None).await);
    }
    for round in 0..3 {
        for shape in ["one connection", "four replicas"] {
            world.seed_join_otp("c_main", "222222", FUTURE).await;
            world.forget_trials().await;
            let before = probe(&world, main, owner).await;
            let mut clients = Vec::new();
            for n in 0..8 {
                clients.push(if shape == "one connection" {
                    single_client.clone()
                } else {
                    replicas[n % 4].client().await
                });
            }
            let racers: Vec<_> = clients
                .into_iter()
                .map(|client| {
                    tokio::spawn(
                        async move { client.join_with_otp(join_request(main, "222222")).await },
                    )
                })
                .collect();
            let results =
                join_with_progress("a join racer", racers, NO_PROGRESS, PROGRESS_CAP).await;
            assert_eq!(results.len(), 8, "{shape}, round {round}");
            assert_one_winner(&world, &results, before, main).await;
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_lost_race_counts_against_its_peer_like_a_used_code() {
    // VEZHA-165/230: a refused code counts as a failure of its peer. The join that loses the
    // race for the code is refused like a used code, so it counts too: with a limit of ONE
    // failure per peer the loser's peer is stopped (before any code is touched), the winner's
    // is not.
    let world = World::create().await;
    let guard = Arc::new(crate::grpc_modes::EnrolmentGuard::new(
        crate::grpc_modes::EnrolmentLimits {
            lock_cooldown_seconds: 60,
            peer_failure_limit: 1,
            peer_window_seconds: 600,
        },
        1,
    ));
    let a = replica_on_own_pool(&world, "replica-a", Some(guard.clone())).await;
    let b = replica_on_own_pool(&world, "replica-b", Some(guard.clone())).await;
    let main = world.id("c_main");
    const PEER_A: &str = "198.51.100.1";
    const PEER_B: &str = "198.51.100.2";
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, world.id("owner")).await;

    let results = joins_held_at_the_write(
        &world,
        vec![
            (a.client().await, Some(PEER_A)),
            (b.client().await, Some(PEER_B)),
        ],
        main,
        "222222",
    )
    .await;
    assert_one_winner(&world, &results, before, main).await;
    let (winner, loser) = if results[0].is_ok() {
        (PEER_A, PEER_B)
    } else {
        (PEER_B, PEER_A)
    };

    world.seed_join_otp("c_main", "333333", FUTURE).await;
    let client = a.client().await;
    let refused = client
        .join_with_otp_via(join_request(main, "333333"), loser)
        .await
        .expect_err("the peer that lost the race is stopped");
    assert_eq!(status_text(&refused), JOIN_REFUSAL);
    assert_eq!(
        world.join_attempts("c_main").await,
        0,
        "refused before the code was touched: the peer's failure was counted"
    );
    client
        .join_with_otp_via(join_request(main, "333333"), winner)
        .await
        .expect("the peer that won is not stopped");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_code_replaced_or_expired_between_the_check_and_the_redeem_is_not_redeemed() {
    // the check compared the code and the redeem spends it some statements later: what if the
    // stored code changed in between? The redeem is held at its claim by a lock on the stored
    // code's row, the stored row is changed, the join is released.
    // A re-minted code is not the one the join compared (the redeem matches the code itself),
    // an expired one is not valid any more (it matches the expiry the check used): both are
    // refused like a used code, nothing is created, and the stored row is left as it is.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = replica_on_own_pool(&world, "replica-a", None).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    for (change, still_stored) in [
        (
            "UPDATE cluster_join_otps SET otp = '333333', attempts = 0",
            "SELECT count(*) FROM cluster_join_otps WHERE otp = '333333'",
        ),
        (
            "UPDATE cluster_join_otps SET expires_at = NOW() - interval '1 minute'",
            "SELECT count(*) FROM cluster_join_otps WHERE expires_at < NOW()",
        ),
    ] {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        let before = probe(&world, main, owner).await;
        // Hold the redeem at its claim: a KEY SHARE lock on the stored code's row lets the
        // check's UPDATE (attempts) through but makes the redeem's DELETE wait. Independent of
        // the order of the statements before it (the owner gate of VEZHA-163 reads `clusters`
        // before the check, so a lock on `clusters` would hold the join BEFORE the check there
        // and prove nothing about the redeem). The stored row is changed inside the lock
        // holder's own transaction.
        let locker = connect_postgres(&url, "code-row-locker")
            .await
            .expect("a lock connection");
        locker
            .batch_execute(&format!(
                "BEGIN; SELECT 1 FROM cluster_join_otps WHERE cluster_id = '{main}' FOR KEY SHARE;"
            ))
            .await
            .expect("lock the code's row");
        let join = {
            let client = client.clone();
            tokio::spawn(async move { client.join_with_otp(join_request(main, "222222")).await })
        };
        wait_for_the_redeem_to_wait(&world).await;
        assert_eq!(
            world.join_attempts("c_main").await,
            1,
            "{change}: the check ran and compared the code before the change"
        );
        locker.batch_execute(change).await.expect("change the code");
        locker.batch_execute("COMMIT").await.expect("release");
        let refused = within("the held join", LOADED_STEP, join)
            .await
            .expect("task")
            .expect_err("the stored code is not the one that was compared");
        assert_eq!(status_text(&refused), JOIN_REFUSAL, "{change}");
        let after = probe(&world, main, owner).await;
        assert_eq!(after.servers, before.servers, "{change}: no server");
        assert_eq!(after.licences, before.licences, "{change}: no licence");
        assert_eq!(world.count(still_stored).await, 1, "{change}: row kept");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failure_after_the_code_is_claimed_leaves_no_server_and_the_code_unspent() {
    // every step of the redeem after the claim of the code fails in turn (a trigger that raises
    // an error): the server row, the licence, the assignment. The claim is undone with the step
    // (they are one statement): no row of the join remains, the code is still stored and
    // usable, and once the fault is gone the same code joins, once.
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    for table in ["servers", "licenses", "server_license_assignments"] {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        world.forget_trials().await;
        let before = probe(&world, main, owner).await;
        plant_fault(&world, table, "INSERT", STATEMENT_ERROR).await;

        let status = client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err("a step of the redeem fails");
        assert_eq!(status_text(&status), DB_FAILURE, "{table}");
        let after = probe(&world, main, owner).await;
        assert_eq!(after.servers, before.servers, "{table}: no server");
        assert_eq!(after.licences, before.licences, "{table}: no licence");
        assert_eq!(
            after.assignments, before.assignments,
            "{table}: no assignment"
        );
        assert_eq!(after.join_otps, 1, "{table}: the code is still stored");
        assert_eq!(
            world.join_attempts("c_main").await,
            1,
            "{table}: the one comparison of the right code was counted"
        );

        remove_fault(&world, table).await;
        client
            .join_with_otp(join_request(main, "222222"))
            .await
            .unwrap_or_else(|e| panic!("{table}: the unspent code joins: {e:?}"));
        let last = probe(&world, main, owner).await;
        assert_eq!(
            (
                last.servers - before.servers,
                last.licences - before.licences
            ),
            (1, 1),
            "{table}: one server and one licence"
        );
        assert_eq!(last.join_otps, 0, "{table}: spent now");
        world.exec("DROP SEQUENCE IF EXISTS fault_fired").await;
    }
}

// ---------------------------------------------------------------------------
// VEZHA-166 QA: the redeem under load, rejection, a killed connection, locks, constraints and the
// legacy column variant. `VEZHA166_QA_ROUNDS` sets the rounds of the stress tests (the QA run
// used 200; the default keeps the database tier short).
// ---------------------------------------------------------------------------

fn qa_rounds() -> usize {
    std::env::var("VEZHA166_QA_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3)
}

/// Rows of a join that must stay in step: the servers of `cluster` without a licence assignment,
/// and the licences of `owner` without one. A join leaves neither, whatever happened to it.
async fn join_orphans(world: &World, cluster: Uuid, owner: Uuid) -> (i64, i64) {
    let servers = world
        .count(&format!(
            "SELECT count(*) FROM servers s WHERE s.cluster_id = '{cluster}' \
             AND NOT EXISTS (SELECT 1 FROM server_license_assignments a WHERE a.server_id = s.id)"
        ))
        .await;
    let licences = world
        .count(&format!(
            "SELECT count(*) FROM licenses l WHERE l.customer_id = '{owner}' \
             AND NOT EXISTS (SELECT 1 FROM server_license_assignments a WHERE a.license_id = l.id)"
        ))
        .await;
    (servers, licences)
}

/// One join per client with `code`, all released at the same moment.
async fn race_joins(
    clients: Vec<EnrollmentClient>,
    cluster: Uuid,
    code: &'static str,
) -> Vec<JoinResult> {
    let barrier = Arc::new(tokio::sync::Barrier::new(clients.len()));
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|client| {
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(cluster, code)).await
            })
        })
        .collect();
    // every completed join is progress: fifty joins over one connection take as long as the host
    // makes them take (8-15 s on a loaded one against the 10 s this used to wait), and the wait
    // fails only when no join completes for `NO_PROGRESS`
    join_with_progress("a racing join", tasks, NO_PROGRESS, PROGRESS_CAP).await
}

/// Waits until exactly one statement of the redeem (`WITH claimed AS ...`) waits for a lock.
async fn wait_for_the_redeem_to_wait(world: &World) {
    until_progress(
        "the redeem to wait for a lock",
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let waiting = world
                .count(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND wait_event_type = 'Lock' AND query LIKE 'WITH claimed AS%'",
                )
                .await;
            if waiting == 1 {
                Observed::Done(())
            } else {
                Observed::Pending(format!("{waiting} redeem statement(s) waiting for a lock"))
            }
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn n_way_joins_with_one_code_make_one_server_over_one_pool_and_over_several() {
    // N = 2..50 joins released together with one code, repeated `qa_rounds()` times, through ONE
    // database connection (the production pool shape: every task shares it) and through twelve
    // (several replicas, with up to five joins on a connection at N = 50). Each round: exactly
    // one winner, every other join gets the answer of a used code, one server, one licence, one
    // assignment, the code gone, and no server or licence left without its assignment.
    let world = World::create().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let single = Enrollment::start(&world.app.state).await;
    let mut replicas = Vec::new();
    for n in 0..12 {
        replicas.push(replica_on_own_pool(&world, &format!("qa-replica-{n}"), None).await);
    }
    for n in [2usize, 3, 5, 8, 16, 50] {
        for shape in ["one pool", "twelve pools"] {
            for round in 0..qa_rounds() {
                world.seed_join_otp("c_main", "222222", FUTURE).await;
                world.forget_trials().await;
                let before = probe(&world, main, owner).await;
                let orphans = join_orphans(&world, main, owner).await;
                let mut clients = Vec::new();
                for i in 0..n {
                    clients.push(if shape == "one pool" {
                        single.client().await
                    } else {
                        replicas[i % replicas.len()].client().await
                    });
                }
                let results = race_joins(clients, main, "222222").await;
                assert_eq!(results.len(), n, "{shape}, N = {n}, round {round}");
                assert_one_winner(&world, &results, before, main).await;
                assert_eq!(
                    join_orphans(&world, main, owner).await,
                    orphans,
                    "{shape}, N = {n}, round {round}: no server or licence without its assignment"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_joins_that_must_be_refused_create_nothing() {
    // the reject paths under load: a wrong code, an expired code, a code of another cluster and
    // no code at all, 16 joins at once over one pool and over four: every one is refused with
    // the one answer of a refused code, nothing is created, and the stored code is neither
    // spent nor touched by the other cluster's joins.
    let world = World::create().await;
    let main = world.id("c_main");
    let other = world.id("c_other");
    let owner = world.id("owner");
    let single = Enrollment::start(&world.app.state).await;
    let mut replicas = Vec::new();
    for n in 0..4 {
        replicas.push(replica_on_own_pool(&world, &format!("qa-reject-{n}"), None).await);
    }
    for round in 0..qa_rounds() {
        for (what, seed, ask, code) in [
            ("wrong code", Some(FUTURE), main, "999999"),
            (
                "expired code",
                Some("NOW() - interval '1 minute'"),
                main,
                "222222",
            ),
            ("the code of another cluster", Some(FUTURE), other, "222222"),
            ("no code stored", None, main, "222222"),
        ] {
            world.exec("DELETE FROM cluster_join_otps").await;
            if let Some(expires) = seed {
                world.seed_join_otp("c_main", "222222", expires).await;
            }
            for shape in ["one pool", "four pools"] {
                world.forget_trials().await;
                let before = probe(&world, main, owner).await;
                let before_other = probe(&world, other, owner).await;
                let orphans = join_orphans(&world, main, owner).await;
                let mut clients = Vec::new();
                for i in 0..16 {
                    clients.push(if shape == "one pool" {
                        single.client().await
                    } else {
                        replicas[i % 4].client().await
                    });
                }
                let results = race_joins(clients, ask, code).await;
                for result in &results {
                    let status = result
                        .as_ref()
                        .expect_err(&format!("{what}, {shape}, round {round}: refused"));
                    assert_eq!(status_text(status), JOIN_REFUSAL, "{what}, {shape}");
                }
                assert!(
                    probe(&world, main, owner).await == before
                        && probe(&world, other, owner).await == before_other,
                    "{what}, {shape}, round {round}: nothing created or spent"
                );
                assert_eq!(join_orphans(&world, main, owner).await, orphans, "{what}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_races_the_minting_of_a_new_code_a_reconnect_and_a_second_cluster_without_error() {
    // two joins with the old code + the mint of a new code (the production route) + a reconnect
    // of a server of the same cluster + a join of another cluster, all at once, `qa_rounds() * 10`
    // times: no join, mint or reconnect answers with an error other than the used-code refusal (no
    // deadlock or serialization failure leaks as an Internal error), the new code is the one
    // stored, and a join made a server (with the owner's trial licence and its assignment when it
    // won the trial race, without them when it lost it) or nothing; a licence never lacks its
    // assignment. Every assertion holds for both outcomes of each race.
    let world = World::create().await;
    let main = world.id("c_main");
    let other = world.id("c_other");
    let owner = world.id("owner");
    let a = replica_on_own_pool(&world, "qa-mix-a", None).await;
    let b = replica_on_own_pool(&world, "qa-mix-b", None).await;
    let server = join_fresh_server(&world, &a.client().await, "111111").await;
    for round in 0..qa_rounds() * 10 {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        world.seed_join_otp("c_other", "444444", FUTURE).await;
        let reconnect_code = world.http_reconnect_otp("c_main", server).await;
        world.forget_trials().await;
        let before = probe(&world, main, owner).await;
        let orphans = join_orphans(&world, main, owner).await;
        let barrier = Arc::new(tokio::sync::Barrier::new(5));
        let join = {
            let (client, barrier) = (a.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(main, "222222")).await
            })
        };
        let second_join = {
            let (client, barrier) = (b.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(main, "222222")).await
            })
        };
        let join_other = {
            let (client, barrier) = (b.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client.join_with_otp(join_request(other, "444444")).await
            })
        };
        let reconnect = {
            let (client, barrier) = (a.client().await, barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                client
                    .reconnect_with_otp(reconnect_request(server, &reconnect_code))
                    .await
            })
        };
        barrier.wait().await;
        let minted = world.http_join_otp("c_main").await;
        let joins = [
            within("join", LOADED_STEP, join).await.expect("task"),
            within("second join", LOADED_STEP, second_join)
                .await
                .expect("task"),
        ];
        let other_join = within("join other", LOADED_STEP, join_other)
            .await
            .expect("task");
        let reconnect = within("reconnect", LOADED_STEP, reconnect)
            .await
            .expect("task");
        other_join.unwrap_or_else(|e| panic!("round {round}: the other cluster's join: {e:?}"));
        reconnect.unwrap_or_else(|e| panic!("round {round}: the reconnect: {e:?}"));
        let mut won = 0;
        for result in &joins {
            match result {
                Ok(_) => won += 1,
                Err(status) => assert_eq!(status_text(status), JOIN_REFUSAL, "round {round}"),
            }
        }
        assert!(won <= 1, "round {round}: one code, at most one server");
        let after = probe(&world, main, owner).await;
        assert_eq!(
            after.servers - before.servers,
            won,
            "round {round}: servers"
        );
        // The trial is minted once per CUSTOMER (VEZHA-164) and this round started with none
        // (`forget_trials`). The other cluster's join always succeeded (checked above), so at
        // least one join of the owner found no trial, and exactly one join (that one or the main
        // cluster's winner) mints it, whatever the order: the delta is 1, never `won + 1`
        // (the old expectation passed only while the main join lost the race to the new code).
        assert_eq!(
            after.licences - before.licences,
            1,
            "round {round}: licences (one trial for the owner, won = {won})"
        );
        // that trial has exactly one assignment, on a server of the main cluster (its winning
        // join) or of the other cluster; a join that minted nothing made no assignment: the
        // server, licence and assignment of a join come together or not at all.
        assert_eq!(
            world
                .count(&format!(
                    "SELECT count(*) FROM server_license_assignments a \
                     JOIN licenses l ON l.id = a.license_id \
                     WHERE l.customer_id = '{owner}' AND l.is_trial"
                ))
                .await,
            1,
            "round {round}: the one trial has exactly one assignment"
        );
        let holder_cluster = world
            .text(&format!(
                "SELECT s.cluster_id::text FROM server_license_assignments a \
                 JOIN licenses l ON l.id = a.license_id \
                 JOIN servers s ON s.id = a.server_id \
                 WHERE l.customer_id = '{owner}' AND l.is_trial"
            ))
            .await;
        let main_holds_it = holder_cluster == main.to_string();
        assert!(
            main_holds_it || holder_cluster == other.to_string(),
            "round {round}: the trial sits on a server of one of the two clusters"
        );
        if main_holds_it {
            assert_eq!(
                won, 1,
                "round {round}: only a winning main join can hold it"
            );
        }
        assert_eq!(
            after.assignments - before.assignments,
            i64::from(main_holds_it),
            "round {round}: assignments of the main cluster (won = {won})"
        );
        // What a join leaves behind, whatever the order of the races. A licence is only ever minted
        // together with the assignment that attaches it (checked above: the one trial has one
        // assignment), so the owner has no licence without an assignment beyond those the round
        // started with. A SERVER without an assignment is legitimate: the join that loses the
        // trial race (the other cluster's join of the same owner minted the trial first) enrols
        // its server without a trial (`the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors`),
        // so each server the main cluster gained (`won`, 0 or 1) is unassigned unless it holds the
        // trial: the unassigned servers of the main cluster grow by `won - main_holds_it` and no
        // more (never by a server in an error state or a half-made join). Asserting that they
        // are unchanged (the old expectation) held only while the main join won the trial race
        // or lost the code race: CI run 45236237561 failed it with (4, 0) against (3, 0).
        let (orphan_servers, orphan_licences) = join_orphans(&world, main, owner).await;
        assert_eq!(
            orphan_servers - orphans.0,
            won - i64::from(main_holds_it),
            "round {round}: servers of the main cluster without an assignment (won = {won}, main holds the trial = {main_holds_it})"
        );
        assert_eq!(
            orphan_licences, orphans.1,
            "round {round}: a licence of the owner without an assignment"
        );
        assert_eq!(
            world
                .text(&format!(
                    "SELECT otp FROM cluster_join_otps WHERE cluster_id = '{main}'"
                ))
                .await,
            minted,
            "round {round}: the minted code is the stored one, a late join never deleted it"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_killed_in_the_middle_of_the_redeem_leaves_no_server_and_the_code_unspent() {
    // the redeem waits for a lock on `servers`; another session terminates its backend
    // (pg_terminate_backend) while it waits. The join answers the generic database failure and
    // is NOT run again, nothing of it is left (the claim of the code is undone with the
    // statement), and the pool reconnects, so the same code then joins once.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    let locker = connect_postgres(&url, "table-locker")
        .await
        .expect("lock connection");
    locker
        .batch_execute("BEGIN; LOCK TABLE servers IN ACCESS EXCLUSIVE MODE;")
        .await
        .expect("lock");
    let join = {
        let client = client.clone();
        tokio::spawn(async move { client.join_with_otp(join_request(main, "222222")).await })
    };
    wait_for_the_redeem_to_wait(&world).await;
    world
        .exec(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND query LIKE 'WITH claimed AS%'",
        )
        .await;
    let status = within("the killed join", LOADED_STEP, join)
        .await
        .expect("task")
        .expect_err("the connection was killed");
    locker.batch_execute("COMMIT").await.expect("release");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(after.licences, before.licences, "no licence");
    assert_eq!(after.assignments, before.assignments, "no assignment");
    assert_eq!(after.join_otps, 1, "the code is still stored");
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool reconnected and the unspent code joins");
    let last = probe(&world, main, owner).await;
    assert_eq!(
        (
            last.servers - before.servers,
            last.licences - before.licences,
            last.join_otps
        ),
        (1, 1, 0)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_retry_after_a_join_whose_answer_was_lost_is_one_used_code_failure_not_a_lock_out() {
    // the join committed but its answer never reached the agent (a dropped network): the agent
    // retries with the same code. The code is spent, so it gets the refusal of a used code (the
    // server it made stays, as before VEZHA-166: nobody knows its id) and the retry costs its
    // peer exactly ONE failure: with a limit of two the peer can still enrol with a new code,
    // and is stopped by the second failure.
    let world = World::create().await;
    let guard = Arc::new(crate::grpc_modes::EnrolmentGuard::new(
        crate::grpc_modes::EnrolmentLimits {
            lock_cooldown_seconds: 60,
            peer_failure_limit: 2,
            peer_window_seconds: 600,
        },
        1,
    ));
    let enrollment = Enrollment::start_with_guard(&world.app.state, guard).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    const PEER: &str = "198.51.100.7";
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let lost = client
        .join_with_otp_via(join_request(main, "222222"), PEER)
        .await
        .expect("the first call commits");
    drop(lost); // the answer never arrived
    let retry = client
        .join_with_otp_via(join_request(main, "222222"), PEER)
        .await
        .expect_err("the code is spent");
    assert_eq!(status_text(&retry), JOIN_REFUSAL);
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM servers WHERE cluster_id = '{main}' AND name = 'joiner-01'"
            ))
            .await,
        1,
        "the first call's server exists, the retry made none"
    );
    world.seed_join_otp("c_main", "333333", FUTURE).await;
    client
        .join_with_otp_via(join_request(main, "333333"), PEER)
        .await
        .expect("one failure is not a lock-out: the peer enrols with a new code");
    let again = client
        .join_with_otp_via(join_request(main, "333333"), PEER)
        .await
        .expect_err("spent");
    assert_eq!(status_text(&again), JOIN_REFUSAL);
    world.seed_join_otp("c_main", "444444", FUTURE).await;
    let stopped = client
        .join_with_otp_via(join_request(main, "444444"), PEER)
        .await
        .expect_err("the second failure stops the peer");
    assert_eq!(status_text(&stopped), JOIN_REFUSAL);
    assert_eq!(
        world.join_attempts("c_main").await,
        0,
        "refused before the code was touched"
    );
}

/// A join whose redeem waits for the cluster's row, which a deletion of the cluster holds
/// (`FOR UPDATE`, as `DELETE FROM clusters` takes it before it cascades). The redeem locks the
/// cluster's row BEFORE the code's (the order of the deletion), so the deletion's cascade to the
/// code goes through at once and nothing waits for anything held by the other: no lock cycle, no
/// deadlock abort after 1 s (VEZHA-166 TL: the first version took the code first and the cluster
/// second, and Postgres ended the cycle by aborting the join with the generic failure).
/// `delete_cluster` commits the deletion, otherwise it is rolled back.
async fn join_that_meets_a_cluster_deletion(delete_cluster: bool) {
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let other = world.id("c_other");
    let owner = world.id("owner");
    world.seed_join_otp("c_other", "222222", FUTURE).await;
    let before = probe(&world, other, owner).await;
    let deleter = connect_postgres(&url, "cluster-deleter")
        .await
        .expect("connection");
    deleter
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM clusters WHERE id = '{other}' FOR UPDATE;"
        ))
        .await
        .expect("the deletion holds the cluster row");
    let join = {
        let client = client.clone();
        tokio::spawn(async move { client.join_with_otp(join_request(other, "222222")).await })
    };
    wait_for_the_redeem_to_wait(&world).await;
    // the cascade of the deletion reaches the code row: free, because the redeem has not
    // claimed it (it waits for the cluster row first); the old order deadlocked here
    let started = std::time::Instant::now();
    within(
        "the cascade of the deletion",
        STEP,
        deleter.batch_execute(&format!(
            "DELETE FROM cluster_join_otps WHERE cluster_id = '{other}'"
        )),
    )
    .await
    .expect("the cascade is not a deadlock victim");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "the cascade did not wait for a lock cycle to be broken ({:?})",
        started.elapsed()
    );
    let end = if delete_cluster {
        format!("DELETE FROM clusters WHERE id = '{other}'; COMMIT")
    } else {
        "ROLLBACK".to_string()
    };
    deleter
        .batch_execute(&end)
        .await
        .expect("end of the deletion");
    let joined = within("the join", LOADED_STEP, join).await.expect("task");
    let after = probe(&world, other, owner).await;
    if delete_cluster {
        // the cluster is gone: nothing to enrol into, the answer of a used code
        let status = joined.expect_err("the cluster was deleted while the join waited");
        assert_eq!(status_text(&status), JOIN_REFUSAL);
        assert_eq!(after.servers, 0);
        assert_eq!(after.licences, before.licences);
        assert_eq!(after.assignments, 0);
    } else {
        // the deletion rolled back (its cascade with it): the join was never in its way
        joined.expect("the join succeeds once the deletion ended");
        assert_eq!(after.servers - before.servers, 1);
        assert_eq!(after.licences - before.licences, 1);
        assert_eq!(after.join_otps, 0);
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_that_meets_a_cluster_deletion_takes_the_cluster_lock_first_and_no_cycle_forms() {
    join_that_meets_a_cluster_deletion(false).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_join_that_waits_while_its_cluster_is_deleted_is_refused_like_a_used_code() {
    join_that_meets_a_cluster_deletion(true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_unique_violation_in_the_redeem_fails_the_whole_join_with_the_generic_error() {
    // the schema has no unique key on a server's name or hostname, but a deployment may add one:
    // a violation in the server insert fails the one statement, so the code is NOT spent, no
    // licence is left, and the error is the one fixed text (no constraint or column name).
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world
        .exec(&format!(
            "INSERT INTO servers (id, cluster_id, name) VALUES (gen_random_uuid(), '{main}', 'joiner-01'); \
             CREATE UNIQUE INDEX qa_servers_name ON servers (cluster_id, name);"
        ))
        .await;
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the hostname is taken");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert!(!status.message().contains("qa_servers_name"), "{status:?}");
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers);
    assert_eq!(after.licences, before.licences);
    assert_eq!(after.assignments, before.assignments);
    assert_eq!(after.join_otps, 1, "the code stays unspent");
    world.exec("DROP INDEX qa_servers_name").await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("without the violation the same code joins");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_column_variant_of_the_redeem_is_atomic_and_one_code_makes_one_server() {
    // `redeem_join_otp` falls back on a statement without the columns the schema script adds to
    // `servers` (hostname, os, pinned_ip, platform_paused, ingest_mode) when the full one fails
    // with "undefined column". Every service that serves enrolment applies that script at start,
    // so the variant is only reached on a database altered by hand; it is tested here by
    // removing the columns. It must keep the guarantees of the full statement.
    let world = World::create().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world
        .exec(
            "ALTER TABLE servers DROP COLUMN hostname, DROP COLUMN os, DROP COLUMN pinned_ip, \
             DROP COLUMN platform_paused, DROP COLUMN ingest_mode",
        )
        .await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;

    // a join works: a server named after the host, its licence and assignment, the code spent
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;
    let joined = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the legacy variant joins");
    let after = probe(&world, main, owner).await;
    assert_eq!(
        (
            after.servers - before.servers,
            after.licences - before.licences,
            after.assignments - before.assignments,
            after.join_otps
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(
        world
            .text(&format!(
                "SELECT name FROM servers WHERE id = '{}'",
                joined.server_id
            ))
            .await,
        "joiner-01"
    );

    // a failure at any step leaves nothing and the code unspent
    for table in ["servers", "licenses", "server_license_assignments"] {
        world.seed_join_otp("c_main", "333333", FUTURE).await;
        world.forget_trials().await;
        let before = probe(&world, main, owner).await;
        plant_fault(&world, table, "INSERT", STATEMENT_ERROR).await;
        let status = client
            .join_with_otp(join_request(main, "333333"))
            .await
            .expect_err("a step fails");
        assert_eq!(status_text(&status), DB_FAILURE, "{table}");
        let after = probe(&world, main, owner).await;
        assert_eq!(
            (
                after.servers,
                after.licences,
                after.assignments,
                after.join_otps
            ),
            (before.servers, before.licences, before.assignments, 1),
            "{table}"
        );
        remove_fault(&world, table).await;
        world.exec("DROP SEQUENCE IF EXISTS fault_fired").await;
    }
    // the same code is still stored: eight joins at once make one server
    let replicas = [
        replica_on_own_pool(&world, "qa-legacy-a", None).await,
        replica_on_own_pool(&world, "qa-legacy-b", None).await,
    ];
    let before = probe(&world, main, owner).await;
    let mut clients = Vec::new();
    for i in 0..8 {
        clients.push(replicas[i % 2].client().await);
    }
    let results = race_joins(clients, main, "333333").await;
    assert_one_winner(&world, &results, before, main).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bootstrap_token_is_valid_across_replicas_and_restarts() {
    // VEZHA-168 flipped this pin DELIBERATELY (it was `..._valid_only_in_the_process_that_issued_it`):
    // JoinWithOtp consumes the OTP and creates the server, THEN hands out a token. The token is a
    // row of `bootstrap_tokens` (its SHA-256 only), so a MintCert that reaches another replica, or a
    // process that restarted in between, honours it, exactly once.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let first = Enrollment::start(&world.app.state).await;
    let pool_b = crate::PgPool::new(&url, "second-replica")
        .await
        .expect("a second pool");
    let second = Enrollment::start_with_pool(&world.app.state, pool_b).await;
    let (client_1, client_2) = (first.client().await, second.client().await);
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, world.id("owner")).await;
    let joined = client_1
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("join on replica 1");
    let after = probe(&world, main, world.id("owner")).await;
    assert_eq!(after.servers - before.servers, 1, "the server exists");
    assert_eq!(after.join_otps, 0, "the OTP is spent");
    // replica 2 honours the token replica 1 issued ...
    client_2
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: joined.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("replica 2 honours the token of replica 1");
    // ... once: it is spent on every replica
    for (name, client) in [("replica 1", &client_1), ("replica 2", &client_2)] {
        let status = client
            .mint_cert(grpc::MintCertRequest {
                bootstrap_token: joined.bootstrap_token.clone(),
                ..Default::default()
            })
            .await
            .expect_err("a token is single use");
        assert_eq!(status.code(), tonic::Code::Unauthenticated, "{name}");
        assert_eq!(
            status.message(),
            "[0x000C0004] Invalid bootstrap token",
            "{name}"
        );
    }
    // a restarted process still honours a token issued before the restart
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let joined = client_1
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("join");
    drop(first);
    let restarted = Enrollment::start(&world.app.state).await;
    restarted
        .client()
        .await
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: joined.bootstrap_token,
            ..Default::default()
        })
        .await
        .expect("a new process honours the token issued before the restart");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn malformed_enrollment_messages_and_unknown_methods_are_plain_grpc_errors() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    for path in [
        "/vezha.v1.Enrollment/JoinWithOtp",
        "/vezha.v1.Enrollment/ReconnectWithOtp",
        "/vezha.v1.Enrollment/MintCert",
    ] {
        // bytes that are not a protobuf message
        let status = client
            .raw(path, vec![0xff, 0xff, 0xff, 0xff, 0x0f])
            .await
            .expect_err("not protobuf");
        assert_eq!(status.code(), tonic::Code::Internal, "{path}: {status:?}");
        // an empty message is a valid message with every field empty
        let status = client
            .raw(path, Vec::new())
            .await
            .expect_err("all fields empty");
        assert!(
            matches!(
                status.code(),
                tonic::Code::InvalidArgument | tonic::Code::Unauthenticated
            ),
            "{path}: {status:?}"
        );
    }
    let status = client
        .raw("/vezha.v1.Enrollment/NoSuchMethod", Vec::new())
        .await
        .expect_err("no such method");
    assert_eq!(status.code(), tonic::Code::Unimplemented);
    // a message over the 4 MiB decode limit is refused by the framing, before any handler
    let status = client
        .raw(
            "/vezha.v1.Enrollment/JoinWithOtp",
            vec![0x0a; 5 * 1024 * 1024],
        )
        .await
        .expect_err("over the decode limit");
    assert_eq!(status.code(), tonic::Code::OutOfRange, "{status:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_enrols_with_a_web_otp_connects_with_its_secret_and_loses_it_on_a_reconnect() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let enrolled = enrol(&world, &client, "c_main").await;
    let server = enrolled.server;
    let secret = enrolled.mint.identity_secret_hex.clone();

    // an enrolled agent MUST prove its identity: without the HMAC it is refused
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
    assert_eq!(welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL);
    assert!(!hub.is_online(server).await);

    // with the secret from MintCert it is admitted, on the licence the join made
    let now = datetime::unix_now();
    let signed = sign_hello(
        default_hello(server),
        &secret,
        "00112233445566778899aabbccddeeff",
        now,
    );
    let agent = FakeAgent::connect_as(&ingress, signed, AgentScript::Obliging).await;
    assert_eq!(agent.welcome.ingest_mode, grpc::IngestMode::Active as i32);
    assert_eq!(
        agent.welcome.effective_license,
        grpc::LicenseLevel::Total as i32
    );
    wait_online(&hub, server).await;
    drop(agent);
    wait_offline(&hub, server).await;

    // the owner asks for a reconnect OTP through the web API (the production
    // route); the agent redeems it. An OTP made for ANOTHER server does not open this one.
    let other_otp = world
        .http_reconnect_otp("c_main", world.id("s_total"))
        .await;
    let status = client
        .reconnect_with_otp(reconnect_request(server, &other_otp))
        .await
        .expect_err("the OTP of s_total does not open the new server");
    assert_eq!(status.code(), tonic::Code::NotFound);
    let otp = world.http_reconnect_otp("c_main", server).await;
    let reconnect = client
        .reconnect_with_otp(reconnect_request(server, &otp))
        .await
        .expect("the reconnect OTP of the production route opens the enrollment");
    let reminted = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: reconnect.bootstrap_token,
            ..Default::default()
        })
        .await
        .expect("mint again");
    assert_ne!(
        reminted.identity_secret_hex, secret,
        "the secret was rotated"
    );
    // the OLD secret no longer works ...
    let old = sign_hello(
        default_hello(server),
        &secret,
        "aabbccddeeff00112233445566778899",
        datetime::unix_now(),
    );
    let mut stream = ingress
        .open_stream(Some(hello_message(old)), &[])
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.rejection_message,
        UNIFORM_IDENTITY_REFUSAL
    );
    // ... and the new one does
    let new = sign_hello(
        default_hello(server),
        &reminted.identity_secret_hex,
        "aabbccddeeff00112233445566778899",
        datetime::unix_now(),
    );
    let agent = FakeAgent::connect_as(&ingress, new, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    drop(agent);
}

/// `POST path` as `token` over the production router.
async fn post_as(world: &World, token: &str, path: &str) -> crate::http_harness::HttpResponse {
    world
        .app
        .fetch(
            TestRequest::new("POST", path)
                .bearer(token)
                .client_ip(&next_client_ip()),
        )
        .await
}

/// VEZHA-197: the two OTP routes need the cluster Admin role (Owner, Admin, platform admin). The
/// codes an Admin or a platform admin mints still work end to end (a join OTP enrols a server, a
/// reconnect OTP reconnects it and rotates its secret), and a Viewer or a Manager gets a 403 and
/// leaves no row behind.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_otps_a_cluster_admin_mints_still_enrol_and_reconnect_and_a_viewer_or_manager_mints_none()
 {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let cluster = world.id("c_main");
    let mut tokens: Vec<(&str, String)> = Vec::new();
    for (email, role) in [
        ("c-admin@vezha.test", "Admin"),
        ("c-manager@vezha.test", "Manager"),
        ("c-viewer@vezha.test", "Viewer"),
    ] {
        let user = SeedUser::new(email);
        user.insert(&world.db).await;
        world
            .exec(&format!(
                "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster}', '{}', '{role}')",
                user.id
            ))
            .await;
        tokens.push((role, world.app.stub.mint(&user.token_spec())));
    }
    let token_of = |role: &str| -> String {
        tokens
            .iter()
            .find(|(r, _)| *r == role)
            .map(|(_, t)| t.clone())
            .expect("a token")
    };
    let join_path = format!("/api/clusters/{cluster}/servers/generate-otp");
    // every OTP row of the database, whatever its subject
    let rows = "SELECT (SELECT count(*) FROM cluster_join_otps) \
                + (SELECT count(*) FROM server_reconnect_otps) + (SELECT count(*) FROM otps)";

    // a Viewer and a Manager get no join code
    let before = world.count(rows).await;
    for role in ["Viewer", "Manager"] {
        let response = post_as(&world, &token_of(role), &join_path).await;
        assert_eq!(response.status.as_u16(), 403, "{role}: {}", response.text());
        assert_eq!(response.json()["code"], "0x0003002A", "{role}");
        assert!(response.json().get("otp").is_none(), "{role}");
    }
    assert_eq!(world.count(rows).await, before, "a refusal wrote a row");

    // an Admin gets one, and it enrols a server
    let response = post_as(&world, &token_of("Admin"), &join_path).await;
    assert_eq!(response.status.as_u16(), 200, "{}", response.text());
    let otp = response.json()["otp"].as_str().expect("an otp").to_string();
    let join = client
        .join_with_otp(join_request(cluster, &otp))
        .await
        .expect("an Admin's join OTP enrols a server");
    let minted = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("mint the certificate");
    let server: Uuid = join.server_id.parse().expect("a server id");

    // the platform admin (no membership) gets one as well, and it enrols too
    let root = world.app.stub.mint(
        &crate::oidc_stub::TokenSpec::user("root@vezha.test")
            .sub(world.id("root"))
            .admin(),
    );
    let response = post_as(&world, &root, &join_path).await;
    assert_eq!(response.status.as_u16(), 200, "{}", response.text());
    let root_otp = response.json()["otp"].as_str().expect("an otp").to_string();
    client
        .join_with_otp(join_request(cluster, &root_otp))
        .await
        .expect("a platform admin's join OTP enrols a server");

    // a Viewer and a Manager get no reconnect code for the server just enrolled
    let reconnect_path = format!("/api/clusters/{cluster}/servers/{server}/reconnect-otp");
    let before = world.count(rows).await;
    for role in ["Viewer", "Manager"] {
        let response = post_as(&world, &token_of(role), &reconnect_path).await;
        assert_eq!(response.status.as_u16(), 403, "{role}: {}", response.text());
        assert_eq!(response.json()["code"], "0x0003002C", "{role}");
        assert!(response.json().get("otp").is_none(), "{role}");
    }
    assert_eq!(world.count(rows).await, before, "a refusal wrote a row");

    // an Admin gets one, the agent redeems it and the identity secret is rotated
    let response = post_as(&world, &token_of("Admin"), &reconnect_path).await;
    assert_eq!(response.status.as_u16(), 200, "{}", response.text());
    let otp = response.json()["otp"].as_str().expect("an otp").to_string();
    let reconnect = client
        .reconnect_with_otp(reconnect_request(server, &otp))
        .await
        .expect("an Admin's reconnect OTP reopens the enrollment");
    let reminted = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: reconnect.bootstrap_token,
            ..Default::default()
        })
        .await
        .expect("mint again");
    assert_ne!(
        reminted.identity_secret_hex, minted.identity_secret_hex,
        "the secret was rotated"
    );
}

// ---------------------------------------------------------------------------
// AGENTCONTROL: the hello matrices
// ---------------------------------------------------------------------------

type Hub = Arc<crate::grpc_modes::AgentHub>;

async fn wait_online(hub: &Hub, server: Uuid) {
    within("the hub to register the agent", STEP, async {
        while !hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

async fn wait_offline(hub: &Hub, server: Uuid) {
    within("the hub to deregister the agent", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

fn enum_name<T: TryFrom<i32> + std::fmt::Debug>(value: i32) -> String {
    T::try_from(value)
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|_| format!("unknown({value})"))
}

fn show_ip(ip: &str) -> String {
    if ip == "127.0.0.1" {
        "<peer>".to_string()
    } else if ip.is_empty() {
        "\"\"".to_string()
    } else {
        ip.to_string()
    }
}

/// One line for a `Welcome`; dates as an offset from today.
fn render_welcome(world: &World, welcome: &grpc::Welcome) -> String {
    if welcome.admission != grpc::AdmissionStatus::Admitted as i32 {
        return format!(
            "{} reason={} message={:?}",
            enum_name::<grpc::AdmissionStatus>(welcome.admission).to_uppercase(),
            enum_name::<grpc::RejectionReason>(welcome.rejection_reason),
            welcome.rejection_message,
        );
    }
    let expires = match &welcome.license_expires_at {
        None => "none".to_string(),
        Some(ts) => {
            let at = datetime::from_unix(ts.seconds, 0).expect("a timestamp");
            format!(
                "{} {}Z",
                world.day_offset(datetime::test_support::day_of(at)),
                hms(at)
            )
        }
    };
    let config = welcome.metric_config.as_ref();
    format!(
        "ADMITTED ingest={} ignore={} licence={} expires={expires} ip_policy={} effective_ip={} pinned_ip={}\n      config: topn={} process_limit={} collectors={:?}",
        enum_name::<grpc::IngestMode>(welcome.ingest_mode),
        format!(
            "[{}]",
            welcome
                .ignore_reasons
                .iter()
                .map(|r| enum_name::<grpc::IgnoreReason>(*r))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        enum_name::<grpc::LicenseLevel>(welcome.effective_license),
        enum_name::<grpc::IpMismatchPolicy>(welcome.ip_mismatch_policy),
        show_ip(&welcome.effective_ip),
        show_ip(&welcome.pinned_ip),
        config.map(|c| c.topn_size).unwrap_or(-1),
        config.map(|c| c.process_entry_limit).unwrap_or(-1),
        config
            .map(|c| c.active_collectors.clone())
            .unwrap_or_default(),
    )
}

/// What the hello did to the server row.
async fn render_hello_effects(world: &World, server: Uuid) -> String {
    let row = world
        .db
        .query_one(
            "SELECT agent_version, arch, last_ip, has_gui, COALESCE(last_seen_at > TIMESTAMPTZ '2001-01-01', false) AS seen FROM servers WHERE id = $1",
            &[&server],
        )
        .await
        .expect("the server row");
    let version: Option<String> = row.get("agent_version");
    let shown = |v: Option<String>| match v {
        None => "NULL".to_string(),
        Some(v) if v.len() > 40 => format!("<{} bytes>", v.len()),
        Some(v) => format!("{v:?}"),
    };
    format!(
        "agent_version={} arch={} last_ip={} has_gui={:?} last_seen_at={}",
        shown(version),
        shown(row.get("arch")),
        row.get::<_, Option<String>>("last_ip")
            .map(|i| show_ip(&i))
            .unwrap_or_else(|| "NULL".to_string()),
        row.get::<_, Option<bool>>("has_gui"),
        if row.get::<_, bool>("seen") {
            "set"
        } else {
            "NULL"
        },
    )
}

/// Puts the row back to the state before a hello: `last_seen_at` is reset to a long-past marker
/// (not NULL: since VEZHA-158 a server without a secret that was NEVER seen is refused, and the
/// legacy rows of these tests must stay admissible). The render of the effects and `said` count a
/// row as stamped only when `last_seen_at` is after 2001. Since VEZHA-1 a hello of a server whose
/// `ip_stick_mode` is on pins the address it came from, so the pinned address goes back to its seed
/// too (`203.0.113.50` for the `s_pinned*` servers, none for the others): the rows of a matrix
/// that share a server do not see each other's address in their Welcome.
async fn reset_server_row(world: &World, server: Uuid) {
    world
        .exec(&format!(
            "UPDATE servers SET agent_version = NULL, arch = 'seed-arch', last_ip = NULL, has_gui = NULL, last_seen_at = TIMESTAMPTZ '2000-01-01', \
             pinned_ip = CASE WHEN name LIKE 's\\_pinned%' THEN '203.0.113.50' ELSE '' END WHERE id = '{server}'"
        ))
        .await;
}

/// What a hello got: the `Welcome`, or the status that ended the call, or
/// nothing (the server closed the stream without a message).
// Same reason as `Inbound` in fake_agent.rs: the generated `Welcome` is large and tonic 0.14's
// `Status` is small; the enum is test-only.
#[allow(clippy::large_enum_variant)]
enum HelloOutcome {
    Welcome(grpc::Welcome),
    Status(tonic::Status),
    Closed,
}

/// Opens a stream with `hello`, reads the first answer, and (for an admitted
/// agent) waits for the hub registration, then ends the stream and waits for
/// the deregistration, so the next row starts from an empty hub. Returns the
/// outcome and, for an admitted agent, the effects on the server row.
async fn run_hello(
    world: &World,
    ingress: &Ingress,
    hello: grpc::Hello,
    metadata: &[(&str, &str)],
) -> (HelloOutcome, bool) {
    let hub = world.app.state.agent_hub.clone();
    let parsed = Uuid::parse_str(hello.server_id.trim()).ok();
    match ingress
        .open_stream(Some(hello_message(hello)), metadata)
        .await
    {
        Err(status) => (HelloOutcome::Status(status), false),
        Ok(mut stream) => match stream.next(STEP).await {
            Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::Welcome(welcome)),
            }) => {
                let admitted = welcome.admission == grpc::AdmissionStatus::Admitted as i32;
                if admitted {
                    wait_online(&hub, parsed.expect("an admitted server id")).await;
                }
                let online_now = match parsed {
                    Some(id) => hub.is_online(id).await,
                    None => false,
                };
                stream.close_send();
                if admitted {
                    wait_offline(&hub, parsed.unwrap()).await;
                }
                (HelloOutcome::Welcome(welcome), online_now)
            }
            Inbound::Failed(status) => (HelloOutcome::Status(status), false),
            Inbound::Closed => (HelloOutcome::Closed, false),
            other => panic!("unexpected first answer: {other:?}"),
        },
    }
}

fn render_outcome(world: &World, outcome: &HelloOutcome, online: bool) -> String {
    match outcome {
        HelloOutcome::Welcome(w) => format!(
            "{}\n      hub: {}",
            render_welcome(world, w),
            if online {
                "registered"
            } else {
                "not registered"
            }
        ),
        HelloOutcome::Status(s) => format!("STATUS {}", status_text(s)),
        HelloOutcome::Closed => "stream closed with no message".to_string(),
    }
}

/// A row: reset, say hello, render the outcome and (when admitted) the effects.
async fn hello_row(
    world: &World,
    ingress: &Ingress,
    label: &str,
    server: &str,
    hello: grpc::Hello,
    metadata: &[(&str, &str)],
) -> String {
    let id = world.id(server);
    reset_server_row(world, id).await;
    let (outcome, online) = run_hello(world, ingress, hello, metadata).await;
    let mut text = format!("{label}\n  -> {}", render_outcome(world, &outcome, online));
    if let HelloOutcome::Welcome(w) = &outcome {
        if w.admission == grpc::AdmissionStatus::Admitted as i32 {
            text.push_str(&format!(
                "\n  db: {}",
                render_hello_effects(world, id).await
            ));
        }
    }
    text
}

fn hello_for(world: &World, server: &str) -> grpc::Hello {
    default_hello(world.id(server))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_matrix() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut rows: Vec<String> = Vec::new();
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();

    // ---- which server -------------------------------------------------------
    {
        let w = &world;
        let mut section = Vec::new();
        section.push(
            hello_row(
                w,
                &ingress,
                "legacy hello (no identity proof) for a licensed server",
                "s_total",
                hello_for(w, "s_total"),
                &[],
            )
            .await,
        );
        for (label, id) in [
            ("server_id empty", String::new()),
            ("server_id is not a UUID", "not-a-uuid".to_string()),
            (
                "server_id with surrounding spaces",
                format!(" {} ", w.id("s_total")),
            ),
            ("server_id is the nil UUID", Uuid::nil().to_string()),
            (
                "server_id unknown (random UUID)",
                Uuid::new_v4().to_string(),
            ),
        ] {
            let mut hello = hello_for(w, "s_total");
            hello.server_id = id;
            section.push(hello_row(w, &ingress, label, "s_total", hello, &[]).await);
        }
        for (label, id) in [
            (
                "server_id in upper case",
                w.id("s_total").to_string().to_uppercase(),
            ),
            (
                "server_id without hyphens",
                w.id("s_total").simple().to_string(),
            ),
            (
                "server_id as a URN",
                format!("urn:uuid:{}", w.id("s_total")),
            ),
            ("server_id in braces", format!("{{{}}}", w.id("s_total"))),
        ] {
            let mut hello = hello_for(w, "s_total");
            hello.server_id = id;
            section.push(hello_row(w, &ingress, label, "s_total", hello, &[]).await);
        }
        sections.push((
            "which server (the id is the only claim of a legacy agent)".to_string(),
            section,
        ));
    }

    // ---- what the hello records ----------------------------------------------
    {
        let w = &world;
        let mut section = Vec::new();
        let mut hello = hello_for(w, "s_total");
        hello.agent_version = String::new();
        hello.arch = String::new();
        section.push(
            hello_row(
                w,
                &ingress,
                "agent_version and arch empty (arch keeps its old value, version stays NULL)",
                "s_total",
                hello,
                &[],
            )
            .await,
        );
        let mut hello = hello_for(w, "s_total");
        hello.has_gui = true;
        section.push(hello_row(w, &ingress, "has_gui = true", "s_total", hello, &[]).await);
        let mut hello = hello_for(w, "s_total");
        hello.agent_version = "v".repeat(100_000);
        section.push(
            hello_row(
                w,
                &ingress,
                "agent_version of 100000 bytes (cut to 64, VEZHA-169)",
                "s_total",
                hello,
                &[],
            )
            .await,
        );
        let mut hello = hello_for(w, "s_total");
        hello.hostname = "other-host".to_string();
        hello.os = "windows".to_string();
        hello.os_version = "11".to_string();
        hello.proxy_in_use = true;
        hello.proxy_type = "socks5".to_string();
        hello.local_ips = vec!["10.9.9.9".to_string()];
        hello.session_id = String::new();
        section.push(hello_row(w, &ingress, "hostname, os, os_version, proxy fields, local_ips and an empty session_id (none is stored or used)", "s_total", hello, &[]).await);
        sections.push(("what the hello records on the server row (version, arch, last_ip, has_gui, last_seen_at only)".to_string(), section));
    }

    // ---- who the server is shown as: IP, pinning, stick mode --------------------
    {
        let w = &world;
        let mut section = Vec::new();
        let with_ip = |server: &str, ip: &str| {
            let mut hello = hello_for(w, server);
            hello.agent_public_ip = ip.to_string();
            hello
        };
        section.push(
            hello_row(
                w,
                &ingress,
                "no public IP, no forwarded header: the gRPC peer is the effective IP",
                "s_pinned",
                hello_for(w, "s_pinned"),
                &[],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "pinned 203.0.113.50, the agent reports the SAME public IP (policy Allow)",
                "s_pinned",
                with_ip("s_pinned", "203.0.113.50"),
                &[],
            )
            .await,
        );
        section.push(hello_row(w, &ingress, "pinned 203.0.113.50, the agent reports ANOTHER IP (policy Allow): admitted, last_ip follows the agent", "s_pinned", with_ip("s_pinned", "198.51.100.9"), &[]).await);
        section.push(hello_row(w, &ingress, "same, owner policy REJECT: the policy is only TOLD to the agent, the ingress admits", "s_pinned_reject", with_ip("s_pinned_reject", "198.51.100.9"), &[]).await);
        section.push(
            hello_row(
                w,
                &ingress,
                "same, owner policy IGNORE",
                "s_pinned_ignore",
                with_ip("s_pinned_ignore", "198.51.100.9"),
                &[],
            )
            .await,
        );
        w.exec(&format!(
            "UPDATE servers SET ip_stick_mode = FALSE WHERE id = '{}'",
            w.id("s_pinned_reject")
        ))
        .await;
        section.push(
            hello_row(
                w,
                &ingress,
                "same, ip_stick_mode = false on the server (VEZHA-1: the column is read: the pinned address is not the effective one, so the hello is told Ignore with IP_MISMATCH)",
                "s_pinned_reject",
                with_ip("s_pinned_reject", "198.51.100.9"),
                &[],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "x-forwarded-for 198.51.100.7 only",
                "s_total",
                hello_for(w, "s_total"),
                &[("x-forwarded-for", "198.51.100.7")],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "x-forwarded-for with a chain: the right-most entry that is not a trusted proxy counts (the 10.x entries are ours)",
                "s_total",
                hello_for(w, "s_total"),
                &[("x-forwarded-for", "198.51.100.7, 10.0.0.1, 10.0.0.2")],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "x-forwarded-for first entry garbage: only the right-most untrusted entry is read",
                "s_total",
                hello_for(w, "s_total"),
                &[("x-forwarded-for", "garbage, 198.51.100.7")],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "the agent's own public IP does NOT beat x-forwarded-for (VEZHA-161): the header decides the effective IP, the claim is only stored as last_ip",
                "s_total",
                with_ip("s_total", "203.0.113.9"),
                &[("x-forwarded-for", "198.51.100.7")],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "agent_public_ip garbage: ignored",
                "s_total",
                with_ip("s_total", "999.1.1.1"),
                &[],
            )
            .await,
        );
        section.push(
            hello_row(
                w,
                &ingress,
                "agent_public_ip is an IPv6 address",
                "s_total",
                with_ip("s_total", "2001:db8::1"),
                &[],
            )
            .await,
        );
        sections.push(("IP: effective IP, pinned IP, the owner's mismatch policy (told to the agent, not enforced)".to_string(), section));
    }

    // ---- the owner and the server states the ingress does and does not look at --
    {
        let w = &world;
        let mut section = Vec::new();
        for (label, server) in [
            ("owner BLOCKED", "s_blocked_owner"),
            ("owner DELETED", "s_deleted_owner"),
            (
                "owner platform-paused (app_users.platform_paused) with a bogus app_users.license_level",
                "s_owner_paused",
            ),
            (
                "server platform-paused (servers.platform_paused)",
                "s_paused",
            ),
            ("server ingest_mode = Ignore", "s_ignore"),
        ] {
            section.push(hello_row(w, &ingress, label, server, hello_for(w, server), &[]).await);
        }
        sections.push(("owner and server state".to_string(), section));
    }

    for (title, section) in sections {
        rows.push(format!("== {title} ==\n\n{}", section.join("\n\n")));
    }
    let text = format!(
        "gRPC AgentControl/AgentStream, the first message (Hello) and the Welcome, on the real\n\
         ingress server over loopback, no GeoIP database, no identity secret on the servers.\n\
         `<peer>` is the loopback address of the test client. Dates are offsets from today.\n\
         `db:` is what the hello wrote on the server row (it is reset before each row; `arch`\n\
         starts as \"seed-arch\"). `hub:` is whether the agent is in the hub right after the Welcome.\n\n{}",
        rows.join("\n\n")
    );
    record("handshake_matrix", &world.norm().text(&text));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_licence_matrix() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut rows: Vec<String> = Vec::new();
    for (label, server) in [
        ("licence Total, 30 days left", "s_total"),
        ("licence 360", "s_360"),
        ("licence 720", "s_720"),
        (
            "licence level the ingress does not know (`Bogus`: licenses nothing, no expiry)",
            "s_bogus",
        ),
        ("no licence assigned", "s_nolic"),
        ("licence ended yesterday", "s_expired"),
        (
            "licence ends TODAY (still valid: no grace day, no cut-off hour)",
            "s_ends_today",
        ),
        ("licence starts tomorrow", "s_not_started"),
        ("licence is_active = false", "s_inactive"),
        ("licence soft-deleted (deleted_at)", "s_lic_deleted"),
        (
            "licence PAUSED by an admin (paused_at set, is_active still true: does not licence)",
            "s_lic_paused",
        ),
        ("assignment deactivated yesterday", "s_assign_deactivated"),
        (
            "assignment that activates in 5 days (not yet active: does not licence)",
            "s_assign_future",
        ),
        (
            "two licences: Total assigned 100 days ago, 360 assigned 10 days ago (the HIGHEST level wins, not the newest)",
            "s_two",
        ),
        (
            "two licences: Total valid, a newer 720 that ended yesterday (the expired one is skipped)",
            "s_two_expired_newer",
        ),
        ("server platform-paused, licensed", "s_paused"),
        (
            "server platform-paused AND unlicensed (both reasons, in this order)",
            "s_paused_nolic",
        ),
        (
            "server ingest_mode = Ignore, licensed (Ignore with NO reason)",
            "s_ignore",
        ),
    ] {
        rows.push(
            hello_row(
                &world,
                &ingress,
                label,
                server,
                hello_for(&world, server),
                &[],
            )
            .await,
        );
    }
    // the whole licence state of a server that has none on the owner level
    let text = format!(
        "gRPC AgentControl: the policy in the Welcome for every licence and server state\n\
         (hello of a legacy agent, loopback, no GeoIP). `ingest` Ignore tells the agent to\n\
         stop sending telemetry; the ingress itself keeps accepting it (see telemetry_acceptance).\n\
         The proto also declares RejectionReason IP_MISMATCH_REJECTED, which is never produced\n\
         (INVALID_CERT is, for every identity refusal: see handshake_identity_matrix; CLUSTER_DISABLED\n\
         since VEZHA-163; IgnoreReason IP_MISMATCH since VEZHA-1, see ip_stick_tests).\n\n{}",
        rows.join("\n\n")
    );
    record("handshake_licence_matrix", &world.norm().text(&text));
}

fn signed_hello(
    world: &World,
    server: &str,
    secret_hex: &str,
    nonce: &str,
    ts: i64,
) -> grpc::Hello {
    sign_hello(hello_for(world, server), secret_hex, nonce, ts)
}

const NONCE: &str = "00112233445566778899aabbccddeeff";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_identity_matrix() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let mut rows: Vec<String> = Vec::new();
    let s = "s_secret";
    let row = |label: &'static str, server: &'static str, hello: grpc::Hello| {
        let world = &world;
        let ingress = &ingress;
        async move { hello_row(world, ingress, label, server, hello, &[]).await }
    };
    rows.push(
        row(
            "no proof fields (a legacy agent on a server that HAS a secret)",
            s,
            hello_for(&world, s),
        )
        .await,
    );
    rows.push(
        row(
            "valid proof, timestamp now",
            s,
            signed_hello(&world, s, SECRET_HEX, NONCE, now),
        )
        .await,
    );
    rows.push(
        row(
            "the SAME hello again later (a replay: the nonce was used by the first)",
            s,
            signed_hello(&world, s, SECRET_HEX, NONCE, now),
        )
        .await,
    );
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        let last = hello.identity_hmac_hex.pop().unwrap();
        hello
            .identity_hmac_hex
            .push(if last == '0' { '1' } else { '0' });
        rows.push(row("HMAC with its last hex digit changed", s, hello).await);
    }
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        hello.identity_hmac_hex = "zz".repeat(32);
        rows.push(row("HMAC that is not hex", s, hello).await);
    }
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, &nonce_of(10), now);
        hello.identity_hmac_hex = hello.identity_hmac_hex.to_uppercase();
        rows.push(row("HMAC in upper-case hex (decoded the same)", s, hello).await);
    }
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        hello.identity_hmac_hex.truncate(32);
        rows.push(row("HMAC truncated to 16 bytes", s, hello).await);
    }
    rows.push(
        row(
            "empty nonce (signed over the empty nonce)",
            s,
            signed_hello(&world, s, SECRET_HEX, "", now),
        )
        .await,
    );
    rows.push(
        row(
            "timestamp 0",
            s,
            signed_hello(&world, s, SECRET_HEX, NONCE, 0),
        )
        .await,
    );
    rows.push(
        row(
            "timestamp 115 s in the past",
            s,
            signed_hello(
                &world,
                s,
                SECRET_HEX,
                &nonce_of(11),
                datetime::unix_now() - 115,
            ),
        )
        .await,
    );
    rows.push(
        row(
            "timestamp 125 s in the past",
            s,
            signed_hello(&world, s, SECRET_HEX, NONCE, datetime::unix_now() - 125),
        )
        .await,
    );
    rows.push(
        row(
            "timestamp 115 s in the future",
            s,
            signed_hello(
                &world,
                s,
                SECRET_HEX,
                &nonce_of(12),
                datetime::unix_now() + 115,
            ),
        )
        .await,
    );
    rows.push(
        row(
            "timestamp 125 s in the future",
            s,
            signed_hello(&world, s, SECRET_HEX, NONCE, datetime::unix_now() + 125),
        )
        .await,
    );
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        hello.session_id = "another-session".to_string();
        rows.push(
            row(
                "session_id changed after signing (the HMAC covers it)",
                s,
                hello,
            )
            .await,
        );
    }
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, &nonce_of(13), now);
        hello.agent_version = "tampered".to_string();
        hello.hostname = "tampered".to_string();
        hello.agent_public_ip = "198.51.100.77".to_string();
        rows.push(
            row(
                "version, hostname and PUBLIC IP changed after signing (not covered by the HMAC)",
                s,
                hello,
            )
            .await,
        );
    }
    rows.push(
        row(
            "signed with another secret",
            s,
            signed_hello(&world, s, &"ab".repeat(32), NONCE, now),
        )
        .await,
    );
    rows.push(row(
        "proof made with s_secret's secret for a server WITHOUT a secret (the proof is not looked at)",
        "s_total",
        {
            let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
            hello.server_id = world.id("s_total").to_string();
            hello
        },
    ).await);
    {
        let mut hello = hello_for(&world, "s_total");
        hello.identity_hmac_hex = "garbage".to_string();
        hello.identity_nonce_hex = "garbage".to_string();
        hello.identity_timestamp = 12345;
        rows.push(
            row(
                "garbage proof fields on a server without a secret (admitted: ignored)",
                "s_total",
                hello,
            )
            .await,
        );
    }
    let text = format!(
        "gRPC AgentControl: the identity proof in the Hello (HMAC-SHA256 over\n\
         `identity_v1|server_id|session_id|nonce|timestamp`, key = the secret MintCert issued).\n\
         Mandatory only when the server row has an `identity_secret`; s_secret has one,\n\
         s_total has none. The window is +-120 s, and a nonce of a verified proof is accepted ONCE per server (VEZHA-159). Every refusal gives the SAME message, and a\n\
         refusal does not tell whether the secret, the nonce or the clock was wrong.\n\n{}",
        rows.join("\n\n")
    );
    record("handshake_identity_matrix", &world.norm().text(&text));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_legacy_server_id_alone_takes_over_the_commands() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    // (the replay half of this test, two live connections from one captured hello, is
    // a_captured_hello_cannot_open_a_second_connection_while_the_first_is_live since VEZHA-159)
    //
    // a server WITHOUT a secret that HAS been seen (the seed stamps `last_seen_at` on every one:
    // a legacy server in service): the server id alone is the identity. The real
    // agent is connected; an attacker who knows only the id connects and the hub
    // then sends every command (a terminal's keystrokes included) to the attacker.
    // Since VEZHA-158 slice A this holds ONLY for a seen server: a never-seen one is refused
    // (a_server_without_a_secret_that_was_never_seen_is_refused_like_a_wrong_proof)
    let server = world.id("s_360");
    let real = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let attacker = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    // the hub registers the attacker just after its welcome: probe until a command lands there
    let mark = attacker.mark();
    within("the hub to route to the second stream", STEP, async {
        loop {
            let _ = hub
                .fire_command(
                    server,
                    9,
                    [("session_id".to_string(), "probe".to_string())].into(),
                )
                .await;
            if !attacker.received_since(mark).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let mark_real = real.mark();
    hub.send_terminal_data(server, "session-1", b"sudo secret\r".to_vec(), 1)
        .await
        .expect("send to the registered stream");
    let seen = attacker
        .wait_for("the keystrokes at the attacker", 0, STEP, |r| match r {
            Received::TerminalData { data, .. } => Some(data.clone()),
            _ => None,
        })
        .await;
    assert_eq!(seen, b"sudo secret\r");
    assert!(
        real.received_since(mark_real).is_empty(),
        "the real agent receives nothing any more"
    );
    // and the same attacker cannot do that to a server that has a secret
    let mut bare = hello_for(&world, "s_secret");
    bare.session_id = "attacker".to_string();
    let mut stream = ingress
        .open_stream(Some(hello_message(bare)), &[])
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.rejection_message,
        UNIFORM_IDENTITY_REFUSAL
    );
    drop(real);
    drop(attacker);
}

/// VEZHA-158 slice A. A server with NO identity secret that was NEVER seen (`last_seen_at IS NULL`:
/// JoinWithOtp done, MintCert never completed, or a legacy row that never connected) is refused
/// with the ONE answer of every other refusal, whatever the hello carries; a server with no
/// secret that HAS been seen keeps the legacy admission; a server that completed MintCert
/// connects with its proof. The cause is in the log (a distinct one), the proof is not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_without_a_secret_that_was_never_seen_is_refused_like_a_wrong_proof() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let now = datetime::unix_now();
    let refusal = (
        REJECTED,
        grpc::RejectionReason::InvalidCert as i32,
        UNIFORM_IDENTITY_REFUSAL.to_string(),
    );

    // the answers a peer already gets for a wrong proof and for an id that is not a server
    assert_eq!(
        answer_to(&ingress, wrong_proof_of(&world, &nonce_of(1), now)).await,
        refusal
    );
    assert_eq!(
        answer_to(&ingress, default_hello(Uuid::new_v4())).await,
        refusal
    );

    // (1) no secret, never seen: the bare id is refused with the same answer
    let never = world.id("s_360");
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{never}'"
        ))
        .await;
    assert_eq!(
        answer_to(&ingress, default_hello(never)).await,
        refusal,
        "a bare hello for a server that has no secret and was never seen"
    );
    // ... also with proof fields (there is no secret to prove, so they cannot open it either)
    let proof_hmac = "ab".repeat(32);
    let mut with_proof = default_hello(never);
    with_proof.identity_hmac_hex = proof_hmac.clone();
    with_proof.identity_nonce_hex = nonce_of(2);
    with_proof.identity_timestamp = now;
    assert_eq!(answer_to(&ingress, with_proof).await, refusal);
    let signed_with_a_guess = sign_hello(default_hello(never), SECRET_HEX, &nonce_of(3), now);
    assert_eq!(answer_to(&ingress, signed_with_a_guess).await, refusal);
    // nothing registered, nothing written: the row stays never seen and has no version
    assert!(
        !hub.is_online(never).await,
        "a refused hello registers nothing"
    );
    let row = world
        .text(&format!(
            "SELECT (last_seen_at IS NULL)::text || ' ' || (agent_version IS NULL)::text FROM servers WHERE id = '{never}'"
        ))
        .await;
    assert_eq!(row, "true true", "the refused hello wrote nothing");
    // the cause is told apart in the log only: one line per hello (the test's window is zero),
    // with the server id and never the proof or the nonce
    tokio::time::sleep(Duration::from_millis(200)).await;
    let text = log.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains(&never.to_string()))
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert!(line.contains("no identity secret and never seen"), "{line}");
        assert!(
            line.contains("rejecting Hello: identity not proven"),
            "{line}"
        );
    }
    assert!(!text.contains(&proof_hmac), "the proof is in the log");
    assert!(!text.contains(SECRET_HEX), "the secret is in the log");
    assert!(!text.contains(&nonce_of(2)), "the nonce is in the log");

    // (2) no secret, HAS been seen: the legacy admission is unchanged (and the hello stamps it)
    let seen = world.id("s_total");
    assert_eq!(
        answer_to(&ingress, default_hello(seen)).await.0,
        ADMITTED,
        "a legacy server in service keeps connecting"
    );
    wait_offline(&hub, seen).await;

    // (3) the production enrolment: JoinWithOtp alone leaves a server with no secret that was
    // never seen (refused); MintCert completes it and the agent connects with its proof, and only
    // with it
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let otp = world.http_join_otp("c_main").await;
    let join = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await
        .expect("join with the OTP");
    let joined: Uuid = join.server_id.parse().expect("a server id");
    assert_eq!(
        answer_to(&ingress, default_hello(joined)).await,
        refusal,
        "joined, MintCert not completed: a bare id opens nothing"
    );
    let mint = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: join.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect("mint the certificate");
    assert_eq!(
        answer_to(&ingress, default_hello(joined)).await,
        refusal,
        "minted: the bare id is refused, as for every server with a secret"
    );
    let proven = sign_hello(
        default_hello(joined),
        &mint.identity_secret_hex,
        &nonce_of(4),
        datetime::unix_now(),
    );
    let agent = FakeAgent::connect_as(&ingress, proven, AgentScript::Obliging).await;
    wait_online(&hub, joined).await;
    drop(agent);
}

/// The hello shapes a peer can send for ONE id (VEZHA-158 QA): a bare id, proof fields of every
/// kind of wrong, a signature made with a guessed secret. The shape number picks the shape, so
/// that the same shape is sent for a server that was never seen and for an id that is not a server.
const NEVER_SEEN_HELLO_SHAPES: u32 = 10;

fn never_seen_hello_shape(shape: u32, server: Uuid, nonce: u32, now: i64) -> grpc::Hello {
    let mut hello = default_hello(server);
    let guess = "ab".repeat(32);
    match shape {
        // bare
        0 => {}
        // all three proof fields, wrong
        1 => {
            hello.identity_hmac_hex = guess;
            hello.identity_nonce_hex = nonce_of(nonce);
            hello.identity_timestamp = now;
        }
        // the proof without its nonce
        2 => {
            hello.identity_hmac_hex = guess;
            hello.identity_timestamp = now;
        }
        // the proof without its timestamp
        3 => {
            hello.identity_hmac_hex = guess;
            hello.identity_nonce_hex = nonce_of(nonce);
        }
        // not hex
        4 => {
            hello.identity_hmac_hex = "zz".repeat(32);
            hello.identity_nonce_hex = nonce_of(nonce);
            hello.identity_timestamp = now;
        }
        // a nonce over the field bound
        5 => {
            hello.identity_hmac_hex = guess;
            hello.identity_nonce_hex = "0".repeat(crate::grpc_modes::IDENTITY_FIELD_MAX_BYTES + 1);
            hello.identity_timestamp = now;
        }
        // stale
        6 => {
            hello.identity_hmac_hex = guess;
            hello.identity_nonce_hex = nonce_of(nonce);
            hello.identity_timestamp = now - 100_000;
        }
        // from the future
        7 => {
            hello.identity_hmac_hex = guess;
            hello.identity_nonce_hex = nonce_of(nonce);
            hello.identity_timestamp = now + 100_000;
        }
        // a hmac of the wrong length
        8 => {
            hello.identity_hmac_hex = "ab".repeat(5);
            hello.identity_nonce_hex = nonce_of(nonce);
            hello.identity_timestamp = now;
        }
        // a well-formed signature under a guessed secret
        _ => hello = sign_hello(hello, SECRET_HEX, &nonce_of(nonce), now),
    }
    hello
}

/// VEZHA-158 QA, no new oracle: whatever a hello for a server without a secret that was never
/// seen carries, the peer's answer is byte for byte the answer to the SAME hello for an id that is
/// not a server, and the proof work the check does (the MACs, the comparisons, the key) is the
/// same. Compared shape by shape, so a branch that answered or computed differently for one kind
/// of malformed field shows here.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_never_seen_server_without_a_secret_answers_and_costs_like_an_unknown_id_for_every_hello_shape()
 {
    use crate::grpc_modes::{HelloIdentity, proof_work, verify_hello_identity};
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let never = world.id("s_360");
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{never}'"
        ))
        .await;
    let now = datetime::unix_now();
    for shape in 0..NEVER_SEEN_HELLO_SHAPES {
        let unknown = Uuid::new_v4();
        // the answer on the wire (distinct nonces: no shape is a replay of another)
        let answer_never = answer_to(
            &ingress,
            never_seen_hello_shape(shape, never, 1_000 + shape, now),
        )
        .await;
        let answer_unknown = answer_to(
            &ingress,
            never_seen_hello_shape(shape, unknown, 2_000 + shape, now),
        )
        .await;
        assert_eq!(answer_never.0, REJECTED, "shape {shape}");
        assert_eq!(answer_never, answer_unknown, "shape {shape}");
        assert_eq!(answer_never.2, UNIFORM_IDENTITY_REFUSAL, "shape {shape}");

        // the work of the check itself
        proof_work::take();
        let outcome = verify_hello_identity(
            &world.db,
            never,
            &never_seen_hello_shape(shape, never, 3_000 + shape, now),
            crate::grpc_modes::LegacyHelloPolicy::Admit,
        )
        .await
        .unwrap();
        let work_never = proof_work::take();
        assert!(
            matches!(outcome, HelloIdentity::Refused(_)),
            "shape {shape}: refused"
        );
        let outcome = verify_hello_identity(
            &world.db,
            unknown,
            &never_seen_hello_shape(shape, unknown, 4_000 + shape, now),
            crate::grpc_modes::LegacyHelloPolicy::Admit,
        )
        .await
        .unwrap();
        let work_unknown = proof_work::take();
        assert!(matches!(outcome, HelloIdentity::Refused(_)));
        assert_eq!(work_never, work_unknown, "shape {shape}: the same work");
    }
    // nothing was written for the never-seen server by any of them
    let row = world
        .text(&format!(
            "SELECT (last_seen_at IS NULL)::text || ' ' || (agent_version IS NULL)::text FROM servers WHERE id = '{never}'"
        ))
        .await;
    assert_eq!(row, "true true");
}

/// VEZHA-158 QA, the way back for a server that the slice refuses: a server with no secret that
/// was never seen (a joined row whose MintCert never completed, and a legacy row that never
/// connected) is recovered by the reconnect OTP alone. The redeem and the MintCert do not say
/// hello (so they are not refused by the never-seen rule), the mint writes the secret, and the
/// agent then connects with its proof; a bare id stays refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_never_seen_server_without_a_secret_is_recovered_by_a_reconnect_otp() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let refusal = (
        REJECTED,
        grpc::RejectionReason::InvalidCert as i32,
        UNIFORM_IDENTITY_REFUSAL.to_string(),
    );

    // (a) JoinWithOtp done, MintCert never done
    let otp = world.http_join_otp("c_main").await;
    let joined: Uuid = client
        .join_with_otp(join_request(world.id("c_main"), &otp))
        .await
        .expect("join with the OTP")
        .server_id
        .parse()
        .expect("a server id");
    // (b) a legacy row that never connected
    let legacy = world.id("s_360");
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{legacy}'"
        ))
        .await;

    for (n, server) in [joined, legacy].into_iter().enumerate() {
        let n = n as u32;
        assert_eq!(
            answer_to(&ingress, default_hello(server)).await,
            refusal,
            "never seen, no secret: refused"
        );
        // the reconnect OTP of the owner's route, then the redeem and the mint
        let code = world.http_reconnect_otp("c_main", server).await;
        let minted = enrol_again(&client, server, &code).await;
        assert_eq!(
            answer_to(&ingress, default_hello(server)).await,
            refusal,
            "minted: a bare id is refused"
        );
        let agent = FakeAgent::connect_as(
            &ingress,
            sign_hello(
                default_hello(server),
                &minted.identity_secret_hex,
                &nonce_of(500 + n),
                datetime::unix_now(),
            ),
            AgentScript::Obliging,
        )
        .await;
        wait_online(&hub, server).await;
        drop(agent);
        wait_offline(&hub, server).await;
        let seen = world
            .text(&format!(
                "SELECT (last_seen_at IS NOT NULL)::text FROM servers WHERE id = '{server}'"
            ))
            .await;
        assert_eq!(seen, "true", "the first proven hello stamps the row");
    }
}

/// A nonce of `n`: 32 hex digits like the agent's.
fn nonce_of(n: u32) -> String {
    format!("{n:032x}")
}

/// What a hello is answered with: the admission, the reason and the text.
async fn answer_to(ingress: &Ingress, hello: grpc::Hello) -> (i32, i32, String) {
    let mut stream = ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    (
        welcome.admission,
        welcome.rejection_reason,
        welcome.rejection_message,
    )
}

/// A hello of `s_secret` whose proof is wrong (a valid signature with its last digit changed):
/// what a refused identity is answered with, the text every replay must be answered with too.
fn wrong_proof_of(world: &World, nonce: &str, now: i64) -> grpc::Hello {
    let mut hello = signed_hello(world, "s_secret", SECRET_HEX, nonce, now);
    let last = hello.identity_hmac_hex.pop().unwrap();
    hello
        .identity_hmac_hex
        .push(if last == '0' { '1' } else { '0' });
    hello
}

const ADMITTED: i32 = grpc::AdmissionStatus::Admitted as i32;
const REJECTED: i32 = grpc::AdmissionStatus::Rejected as i32;

/// VEZHA-159: a hello is admitted ONCE. The same signed hello played again after the first
/// connection ended is refused, with the answer of a wrong proof, and registers nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_captured_hello_is_refused_after_the_first_connection_ended() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_secret");
    let now = datetime::unix_now();
    let wrong = answer_to(&ingress, wrong_proof_of(&world, &nonce_of(900), now)).await;
    assert_eq!(wrong.0, REJECTED);

    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now);
    let first = FakeAgent::connect_as(&ingress, captured.clone(), AgentScript::Obliging).await;
    assert_eq!(first.welcome.admission, ADMITTED);
    wait_online(&hub, server).await;
    drop(first);
    wait_offline(&hub, server).await;

    // the capture, played again (inside the window, after the agent is gone)
    assert_eq!(
        answer_to(&ingress, captured.clone()).await,
        wrong,
        "a replay is answered exactly like a wrong proof"
    );
    assert!(
        !hub.is_online(server).await,
        "the replay registered nothing"
    );
    // the nonce is what is remembered, not the hello: a NEW signature (another session id) over
    // the same nonce is the same use
    let mut resigned = captured.clone();
    resigned.session_id = "another-session".to_string();
    let resigned = sign_hello(resigned, SECRET_HEX, &nonce_of(1), now);
    assert_eq!(answer_to(&ingress, resigned).await, wrong);
    // while a fresh nonce (what a reconnecting agent sends) is admitted, again and again
    for n in 2..7 {
        let agent = FakeAgent::connect_as(
            &ingress,
            signed_hello(
                &world,
                "s_secret",
                SECRET_HEX,
                &nonce_of(n),
                datetime::unix_now(),
            ),
            AgentScript::Obliging,
        )
        .await;
        assert_eq!(agent.welcome.admission, ADMITTED);
        wait_online(&hub, server).await;
        drop(agent);
        wait_offline(&hub, server).await;
    }
    // and the old capture is still refused after all of them
    assert_eq!(answer_to(&ingress, captured).await, wrong);
}

/// VEZHA-159: a captured hello of a LIVE connection cannot be used even once: the second
/// connection is refused and the first one keeps its registration and its commands.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_captured_hello_cannot_open_a_second_connection_while_the_first_is_live() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_secret");
    let now = datetime::unix_now();
    let wrong = answer_to(&ingress, wrong_proof_of(&world, &nonce_of(900), now)).await;

    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now);
    let first = FakeAgent::connect_as(&ingress, captured.clone(), AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    assert_eq!(answer_to(&ingress, captured).await, wrong);
    // the first connection is still the registered one and still gets the commands
    assert!(hub.is_online(server).await);
    hub.send_terminal_data(server, "session-1", b"ls\r".to_vec(), 1)
        .await
        .expect("send to the registered stream");
    let seen = first
        .wait_for(
            "the keystrokes at the first connection",
            0,
            STEP,
            |r| match r {
                Received::TerminalData { data, .. } => Some(data.clone()),
                _ => None,
            },
        )
        .await;
    assert_eq!(seen, b"ls\r");
    drop(first);
}

/// VEZHA-159: of two identical hellos that arrive at the same moment exactly one is admitted
/// (the check and the remembering are one step). Rounds, each with its own nonce.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn of_two_identical_hellos_at_the_same_moment_exactly_one_is_admitted() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let wrong = answer_to(
        &ingress,
        wrong_proof_of(&world, &nonce_of(900), datetime::unix_now()),
    )
    .await;
    for round in 0..20u32 {
        let hello = signed_hello(
            &world,
            "s_secret",
            SECRET_HEX,
            &nonce_of(round + 1),
            datetime::unix_now(),
        );
        let (a, b) = tokio::join!(
            answer_to(&ingress, hello.clone()),
            answer_to(&ingress, hello)
        );
        let admitted = [&a, &b].iter().filter(|r| r.0 == ADMITTED).count();
        assert_eq!(admitted, 1, "round {round}: {a:?} / {b:?}");
        let refused = [&a, &b].into_iter().find(|r| r.0 == REJECTED).unwrap();
        assert_eq!(refused, &wrong, "the loser is answered like a wrong proof");
    }
    assert_eq!(
        ingress.hello_replay().local().counters().replays_refused,
        20
    );
}

/// VEZHA-159: only a VERIFIED proof is remembered. A flood of hellos whose proof is invalid in
/// every way leaves the memory empty (it cannot be filled, and it cannot be used to burn a nonce
/// before its owner uses it), and a server with no secret remembers nothing either.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_flood_of_hellos_with_an_invalid_proof_leaves_the_nonce_memory_empty() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let mut refused = 0;
    for n in 0..60u32 {
        let nonce = nonce_of(n);
        let mut hellos = vec![
            // a signature with its last digit changed
            wrong_proof_of(&world, &nonce, now),
            // signed with another secret
            signed_hello(&world, "s_secret", &"ab".repeat(32), &nonce, now),
            // a valid signature of a timestamp outside the window
            signed_hello(&world, "s_secret", SECRET_HEX, &nonce, now - 300),
            // no signature at all
            hello_for(&world, "s_secret"),
        ];
        // a server that does not exist
        let mut unknown = signed_hello(&world, "s_secret", SECRET_HEX, &nonce, now);
        unknown.server_id = Uuid::new_v4().to_string();
        hellos.push(unknown);
        for hello in hellos {
            assert_eq!(answer_to(&ingress, hello).await.0, REJECTED);
            refused += 1;
        }
    }
    assert_eq!(refused, 300);
    assert_eq!(
        ingress.hello_replay().local().len(),
        0,
        "nothing was remembered"
    );
    // a server with no secret is admitted on its id alone: whatever nonce it sends is ignored
    for _ in 0..2 {
        let mut legacy = hello_for(&world, "s_total");
        legacy.identity_nonce_hex = nonce_of(5);
        legacy.identity_hmac_hex = "garbage".to_string();
        legacy.identity_timestamp = now;
        assert_eq!(answer_to(&ingress, legacy).await.0, ADMITTED);
    }
    assert_eq!(
        ingress.hello_replay().local().len(),
        0,
        "a legacy hello is not remembered"
    );
    // the nonces the flood used were not burnt: their owner's real hello is admitted once
    let real = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(3), now);
    assert_eq!(answer_to(&ingress, real.clone()).await.0, ADMITTED);
    assert_eq!(ingress.hello_replay().local().len(), 1);
    assert_eq!(answer_to(&ingress, real).await.0, REJECTED);
}

/// An ingress on `world` with a Redis connection to `stub`: one replica of the ingress.
async fn replica_on(world: &World, stub: &crate::redis_stub::RedisStub) -> Ingress {
    let redis = crate::redis_stub::cache_at(stub.url()).await;
    Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: None,
            redis: Some(redis),
        },
    )
    .await
}

/// VEZHA-159: a capture replayed to ANOTHER replica of the ingress (its own local cache has never
/// seen the nonce) is refused through the shared Redis layer, with the answer of a wrong proof.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_replay_made_on_another_replica_is_refused_through_redis() {
    let world = World::create().await;
    let stub = crate::redis_stub::RedisStub::start().await;
    let replica_a = replica_on(&world, &stub).await;
    let replica_b = replica_on(&world, &stub).await;
    let now = datetime::unix_now();
    let wrong = answer_to(&replica_a, wrong_proof_of(&world, &nonce_of(900), now)).await;
    assert_eq!(wrong.0, REJECTED);
    assert!(
        stub.nx_keys().is_empty(),
        "a wrong proof writes nothing to Redis"
    );

    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now);
    assert_eq!(answer_to(&replica_a, captured.clone()).await.0, ADMITTED);
    // written once, for the seconds the nonce is remembered (timestamp now: 120 + 30)
    let keys = stub.nx_keys();
    assert_eq!(keys.len(), 1, "{keys:?}");
    let prefix = format!("vezha:hello-nonce:{}:", world.id("s_secret"));
    assert!(keys[0].0.starts_with(&prefix), "{keys:?}");
    assert!(
        matches!(keys[0].1, Some(ttl) if (148..=150).contains(&ttl)),
        "{keys:?}"
    );
    // the same replica refuses the replay on its own memory: Redis is not asked again
    assert_eq!(answer_to(&replica_a, captured.clone()).await, wrong);
    assert_eq!(replica_a.hello_replay().redis_counters(), (0, 0));
    // the other replica has never seen it, and Redis has
    assert_eq!(answer_to(&replica_b, captured).await, wrong);
    assert_eq!(replica_b.hello_replay().redis_counters(), (1, 0));
    // a fresh nonce is admitted on either replica
    for (replica, n) in [(&replica_a, 2), (&replica_b, 3)] {
        let hello = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(n), now);
        assert_eq!(answer_to(replica, hello).await.0, ADMITTED);
    }
    assert_eq!(stub.nx_keys().len(), 3);
}

/// VEZHA-159: the shared layer fails OPEN. A Redis that answers with an error or never answers
/// does not stop a hello (the local cache still holds for the replica), is counted, and is
/// skipped for a pause so that it costs one bound, not one per hello.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_redis_that_fails_or_hangs_does_not_stop_a_hello() {
    let world = World::create().await;
    let now = datetime::unix_now();
    let hello = |n| signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(n), now);

    // an error
    let stub = crate::redis_stub::RedisStub::start().await;
    let replica = replica_on(&world, &stub).await;
    stub.error_sets();
    let wrong = answer_to(&replica, wrong_proof_of(&world, &nonce_of(900), now)).await;
    assert_eq!(answer_to(&replica, hello(1)).await.0, ADMITTED);
    assert_eq!(replica.hello_replay().redis_counters(), (0, 1));
    // the pause: the next hello does not touch Redis at all, and is admitted
    assert_eq!(answer_to(&replica, hello(2)).await.0, ADMITTED);
    assert_eq!(replica.hello_replay().redis_counters(), (0, 2));
    assert!(
        stub.nx_keys().is_empty(),
        "Redis is not asked while the layer is paused"
    );
    // and the local cache still refuses a replay while Redis is down
    assert_eq!(answer_to(&replica, hello(1)).await, wrong);

    // a Redis that accepts the command and never answers: one bound, then the pause
    let stalled = crate::redis_stub::RedisStub::start().await;
    let replica = replica_on(&world, &stalled).await;
    stalled.stall_sets();
    replica
        .hello_replay()
        .set_redis_bound(Duration::from_millis(600));
    let started = std::time::Instant::now();
    assert_eq!(answer_to(&replica, hello(3)).await.0, ADMITTED);
    let first = started.elapsed();
    assert!(first >= Duration::from_millis(550), "{first:?}");
    assert!(first < Duration::from_secs(5), "{first:?}");
    assert_eq!(replica.hello_replay().redis_counters(), (0, 1));
    let started = std::time::Instant::now();
    assert_eq!(answer_to(&replica, hello(4)).await.0, ADMITTED);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "paused: {:?}",
        started.elapsed()
    );
    assert_eq!(replica.hello_replay().redis_counters(), (0, 2));
}

/// VEZHA-159 QA: the memory is keyed on the NONCE of the parsed server, not on any spelling of
/// the hello. Every spelling an attacker can change without the secret (the case of the HMAC hex,
/// the server id as upper-case, simple, braced or URN text) still verifies, so each must be
/// refused as the replay it is; and the proof cannot be given to another nonce.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_replay_in_another_spelling_of_the_same_hello_is_still_refused() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let wrong = answer_to(&ingress, wrong_proof_of(&world, &nonce_of(900), now)).await;
    let server = world.id("s_secret");

    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now);
    // each spelling alone is ADMITTED by an ingress that has not seen the nonce: take the
    // variants against a second world-state first (a nonce of their own), proving they verify
    let mut spellings: Vec<(&str, grpc::Hello)> = Vec::new();
    let mut upper_hmac = captured.clone();
    upper_hmac.identity_hmac_hex = upper_hmac.identity_hmac_hex.to_uppercase();
    spellings.push(("upper-case HMAC", upper_hmac));
    let mut upper_id = captured.clone();
    upper_id.server_id = server.to_string().to_uppercase();
    spellings.push(("upper-case server id", upper_id));
    let mut simple_id = captured.clone();
    simple_id.server_id = server.simple().to_string();
    spellings.push(("simple server id", simple_id));
    let mut braced_id = captured.clone();
    braced_id.server_id = server.braced().to_string();
    spellings.push(("braced server id", braced_id));
    let mut urn_id = captured.clone();
    urn_id.server_id = server.urn().to_string();
    spellings.push(("URN server id", urn_id));

    // control: the same edits on a hello with a nonce nobody used are admitted (so they verify:
    // the refusals below are the memory's doing, not a broken proof)
    for (n, (label, variant)) in spellings.iter().enumerate() {
        let mut fresh = variant.clone();
        let proof = signed_hello(
            &world,
            "s_secret",
            SECRET_HEX,
            &nonce_of(100 + n as u32),
            now,
        );
        fresh.identity_nonce_hex = proof.identity_nonce_hex.clone();
        fresh.identity_hmac_hex = if *label == "upper-case HMAC" {
            proof.identity_hmac_hex.to_uppercase()
        } else {
            proof.identity_hmac_hex.clone()
        };
        assert_eq!(
            answer_to(&ingress, fresh).await.0,
            ADMITTED,
            "control: {label} verifies"
        );
    }

    assert_eq!(answer_to(&ingress, captured).await.0, ADMITTED);
    for (label, variant) in spellings {
        assert_eq!(
            answer_to(&ingress, variant).await,
            wrong,
            "{label} is a replay of the captured hello"
        );
    }
    // nothing but the spent nonces is remembered: 1 captured + 5 controls
    assert_eq!(ingress.hello_replay().local().len(), 6);
}

/// VEZHA-159 QA: four copies of one hello in flight at the same moment, a hundred rounds, each
/// round with its own nonce: exactly one is admitted every time (the dev's test is 2 x 20).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn of_four_identical_hellos_in_flight_exactly_one_is_admitted_in_a_hundred_rounds() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let wrong = answer_to(
        &ingress,
        wrong_proof_of(&world, &nonce_of(900), datetime::unix_now()),
    )
    .await;
    for round in 0..100u32 {
        let hello = signed_hello(
            &world,
            "s_secret",
            SECRET_HEX,
            &nonce_of(1_000 + round),
            datetime::unix_now(),
        );
        let (a, b, c, d) = tokio::join!(
            answer_to(&ingress, hello.clone()),
            answer_to(&ingress, hello.clone()),
            answer_to(&ingress, hello.clone()),
            answer_to(&ingress, hello)
        );
        let answers = [a, b, c, d];
        let admitted = answers.iter().filter(|r| r.0 == ADMITTED).count();
        assert_eq!(admitted, 1, "round {round}: {answers:?}");
        for refused in answers.iter().filter(|r| r.0 != ADMITTED) {
            assert_eq!(refused, &wrong, "round {round}");
        }
    }
    assert_eq!(
        ingress.hello_replay().local().counters().replays_refused,
        300
    );
}

/// VEZHA-159 QA: restart semantics. The memory of the local cache is per process: after a restart
/// it is empty and a capture inside the window is admitted once more (the documented limit, pinned
/// here so that a change is noticed). With the Redis layer the pair survives the restart.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn after_a_restart_only_the_redis_layer_still_refuses_the_capture() {
    let world = World::create().await;
    let now = datetime::unix_now();
    let wrong_hello = wrong_proof_of(&world, &nonce_of(900), now);

    // without Redis: the second process has an empty memory
    let before_restart = Ingress::start(&world.app.state).await;
    let wrong = answer_to(&before_restart, wrong_hello.clone()).await;
    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(1), now);
    assert_eq!(
        answer_to(&before_restart, captured.clone()).await.0,
        ADMITTED
    );
    assert_eq!(answer_to(&before_restart, captured.clone()).await, wrong);
    drop(before_restart);
    let after_restart = Ingress::start(&world.app.state).await;
    assert_eq!(
        answer_to(&after_restart, captured.clone()).await.0,
        ADMITTED,
        "KNOWN LIMIT: a restart forgets the nonces; the capture is admitted once more"
    );
    assert_eq!(answer_to(&after_restart, captured).await, wrong);

    // with Redis: the pair is in Redis, the restarted process refuses it
    let stub = crate::redis_stub::RedisStub::start().await;
    let before_restart = replica_on(&world, &stub).await;
    let captured = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(2), now);
    assert_eq!(
        answer_to(&before_restart, captured.clone()).await.0,
        ADMITTED
    );
    drop(before_restart);
    let after_restart = replica_on(&world, &stub).await;
    assert_eq!(after_restart.hello_replay().local().len(), 0);
    assert_eq!(answer_to(&after_restart, captured).await, wrong);
    let fresh = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(3), now);
    assert_eq!(answer_to(&after_restart, fresh).await.0, ADMITTED);
}

/// VEZHA-159 QA + TL: the MAC runs over the session id and the nonce before anything is verified,
/// and both are the peer's strings (the gRPC limit is 4 MiB), so a field over
/// `IDENTITY_FIELD_MAX_BYTES` (256; a real agent sends 36, 32 and 64) is refused WITHOUT the MAC,
/// even when the proof over it is a good one, with the answer of a wrong proof, for a server that
/// exists and for an id that is not one, and leaves no trace in the nonce memory. A nonce of
/// exactly the cap is no longer accepted (VEZHA-178 TL F4: a nonce is exactly 32 lowercase hex), a
/// session id of exactly the cap is still accepted (once).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_hello_field_over_the_cap_is_refused_like_a_wrong_proof_and_leaves_no_trace() {
    use crate::grpc_modes::IDENTITY_FIELD_MAX_BYTES;
    assert_eq!(
        IDENTITY_FIELD_MAX_BYTES, 256,
        "a real agent sends 36 + 32 + 64: keep a wide margin"
    );
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let wrong = answer_to(&ingress, wrong_proof_of(&world, &nonce_of(900), now)).await;
    assert_eq!(wrong.0, REJECTED);

    // FLIPPED by VEZHA-178 TL F4 (see TESTING.md `## VEZHA-178 / VEZHA-181 integration`). Before: a
    // NONCE of exactly the cap, signed, was admitted once and remembered once. Now the nonce must be
    // exactly 32 lowercase hex (the shape every agent sends), so a signed nonce of the cap's length is
    // refused like a wrong proof and leaves no trace; the cap itself is kept for the other fields and
    // the exactly-at-the-cap case moves to the SESSION ID (signed, admitted once, remembered once).
    let at_cap = "ab".repeat(IDENTITY_FIELD_MAX_BYTES / 2);
    assert_eq!(at_cap.len(), IDENTITY_FIELD_MAX_BYTES);
    let refused_shape = signed_hello(&world, "s_secret", SECRET_HEX, &at_cap, now);
    assert_eq!(answer_to(&ingress, refused_shape).await, wrong);
    assert_eq!(ingress.hello_replay().local().len(), 0);
    let mut session_at_cap = hello_for(&world, "s_secret");
    session_at_cap.session_id = "s".repeat(IDENTITY_FIELD_MAX_BYTES);
    let captured = sign_hello(session_at_cap, SECRET_HEX, &nonce_of(904), now);
    assert_eq!(answer_to(&ingress, captured.clone()).await.0, ADMITTED);
    assert_eq!(answer_to(&ingress, captured).await, wrong);
    assert_eq!(ingress.hello_replay().local().len(), 1);

    // one byte over, a megabyte, and the 3 MiB the gRPC limit allows: all SIGNED, all refused
    let over = format!("{at_cap}a");
    let megabyte = "ab".repeat(512 * 1024);
    let huge = "cd".repeat(3 * 512 * 1024);
    for (label, nonce) in [("cap + 1", &over), ("1 MiB", &megabyte), ("3 MiB", &huge)] {
        let hello = signed_hello(&world, "s_secret", SECRET_HEX, nonce, now);
        assert_eq!(
            answer_to(&ingress, hello).await,
            wrong,
            "a signed nonce of {label}"
        );
    }
    // the session id is signed too, and so is capped
    let mut long_session = hello_for(&world, "s_secret");
    long_session.session_id = "s".repeat(IDENTITY_FIELD_MAX_BYTES + 1);
    let long_session = sign_hello(long_session, SECRET_HEX, &nonce_of(901), now);
    assert_eq!(answer_to(&ingress, long_session).await, wrong);
    // so is the proof
    let mut long_proof = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(902), now);
    long_proof.identity_hmac_hex = "ab".repeat(IDENTITY_FIELD_MAX_BYTES);
    assert_eq!(answer_to(&ingress, long_proof).await, wrong);
    // an unsigned one, and the same for an id that is not a server (the cap does not depend on it)
    let mut unsigned = hello_for(&world, "s_secret");
    unsigned.identity_nonce_hex = huge.clone();
    unsigned.identity_hmac_hex = "00".repeat(32);
    unsigned.identity_timestamp = now;
    let started = std::time::Instant::now();
    assert_eq!(answer_to(&ingress, unsigned).await, wrong);
    eprintln!(
        "MEASURED: a refused hello with a 3 MiB nonce took {:?}",
        started.elapsed()
    );
    let mut unknown = default_hello(Uuid::new_v4());
    unknown.identity_nonce_hex = huge;
    unknown.identity_hmac_hex = "00".repeat(32);
    unknown.identity_timestamp = now;
    assert_eq!(answer_to(&ingress, unknown).await, wrong);

    // nothing of that reached the memory: only the one hello at the cap is in it
    assert_eq!(ingress.hello_replay().local().len(), 1);
    // and a legitimate hello (the agent's shapes) is still admitted
    let legit = signed_hello(&world, "s_secret", SECRET_HEX, &nonce_of(903), now);
    assert_eq!(answer_to(&ingress, legit).await.0, ADMITTED);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_first_message_matrix() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let server = world.id("s_total");
    let mut rows: Vec<String> = Vec::new();

    async fn first_answer(
        ingress: &Ingress,
        first: Option<Vec<u8>>,
        metadata: &[(&str, &str)],
    ) -> String {
        match OpenStream::start_closed(ingress.channel().await, first, metadata).await {
            Err(status) => format!("STATUS {}", status_text(&status)),
            Ok(mut stream) => match stream.next(STEP).await {
                Inbound::Message(m) => format!(
                    "message {:?}",
                    m.payload.map(|p| match p {
                        grpc::server_to_agent::Payload::Welcome(w) =>
                            format!("welcome admission {}", w.admission),
                        _ => "other".to_string(),
                    })
                ),
                Inbound::Closed => "stream closed with no message".to_string(),
                Inbound::Failed(status) => format!("stream failed {}", status_text(&status)),
                Inbound::Silent => "silence".to_string(),
            },
        }
    }
    let encode = |payload: Option<grpc::agent_to_server::Payload>| {
        prost::Message::encode_to_vec(&grpc::AgentToServer { payload })
    };
    let cases: Vec<(&str, Option<Vec<u8>>)> = vec![
        (
            "first message is a hello",
            Some(encode(Some(grpc::agent_to_server::Payload::Hello(
                default_hello(server),
            )))),
        ),
        ("the client sends nothing and half-closes", None),
        (
            "first message with no payload set (an empty AgentToServer)",
            Some(encode(None)),
        ),
        ("first message with ZERO bytes", Some(Vec::new())),
        (
            "first message is a telemetry sample",
            Some(encode(Some(grpc::agent_to_server::Payload::Telemetry(
                sample_telemetry(server),
            )))),
        ),
        (
            "first message is a command result",
            Some(encode(Some(grpc::agent_to_server::Payload::CommandResult(
                grpc::CommandResult::default(),
            )))),
        ),
        (
            "first message is a heartbeat",
            Some(encode(Some(grpc::agent_to_server::Payload::Heartbeat(
                Default::default(),
            )))),
        ),
        (
            "first message is not protobuf",
            Some(vec![0xff, 0xff, 0xff, 0xff, 0x0f]),
        ),
        (
            "first message is a truncated hello",
            Some({
                let mut bytes = encode(Some(grpc::agent_to_server::Payload::Hello(default_hello(
                    server,
                ))));
                bytes.truncate(bytes.len() / 2);
                bytes
            }),
        ),
        (
            "first message over the 4 MiB decode limit (a 5 MiB hello)",
            Some({
                let mut hello = default_hello(server);
                hello.agent_version = "x".repeat(5 * 1024 * 1024);
                encode(Some(grpc::agent_to_server::Payload::Hello(hello)))
            }),
        ),
    ];
    for (label, bytes) in cases {
        let answer = first_answer(&ingress, bytes, &[]).await;
        rows.push(format!("{label}\n  -> {answer}"));
    }
    // the closed hello stream above ends its registration; wait until it is gone so
    // that the next stream starts from a server that is offline
    wait_offline(&world.app.state.agent_hub, server).await;
    // a second hello after the welcome is read like any other message: ignored
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    stream
        .send(hello_message(default_hello(world.id("s_360"))))
        .await;
    stream
        .send(hello_message(default_hello(Uuid::new_v4())))
        .await;
    // a marker: a command to the first server reaches this stream after the second hellos
    let hub = world.app.state.agent_hub.clone();
    wait_online(&hub, server).await;
    hub.fire_command(
        server,
        9,
        [("session_id".to_string(), "marker".to_string())].into(),
    )
    .await
    .expect("command");
    let after = match stream.next(STEP).await {
        Inbound::Message(grpc::ServerToAgent {
            payload: Some(grpc::server_to_agent::Payload::Command(c)),
        }) => {
            format!(
                "the next message is the marker command (type {})",
                c.command_type
            )
        }
        other => format!("{other:?}"),
    };
    rows.push(format!(
        "two more hellos after the welcome (for another server, for an unknown one)\n  -> {after}; no second welcome; s_360 online: {}, the first server still online: {}",
        hub.is_online(world.id("s_360")).await,
        hub.is_online(server).await,
    ));
    assert!(
        !hub.is_online(world.id("s_360")).await,
        "a later hello registers nothing"
    );
    stream.close_send();
    let text = format!(
        "gRPC AgentControl/AgentStream: what the server does with a first message that is not\n\
         a clean Hello. A failed first-message check is a gRPC status before any Welcome;\n\
         a refused hello is a Welcome with REJECTED (see handshake_matrix).\n\n{}",
        rows.join("\n\n")
    );
    record("handshake_first_message_matrix", &world.norm().text(&text));
}

/// VEZHA-176: an unauthenticated peer must not learn from the answer to a hello whether a server
/// id exists, whether it has an identity secret, or which part of the proof was wrong. Every
/// refusal of the identity check is the SAME Welcome, byte for byte: reason and text.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_identity_refusal_is_the_same_welcome_on_the_wire() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let s = "s_secret";
    let mut cases: Vec<(&str, grpc::Hello)> = vec![
        (
            "unknown server (random UUID)",
            default_hello(Uuid::new_v4()),
        ),
        ("the nil UUID", default_hello(Uuid::nil())),
    ];
    cases.push((
        "unknown server with a well-formed proof made with the real secret of another server",
        sign_hello(default_hello(Uuid::new_v4()), SECRET_HEX, NONCE, now),
    ));
    cases.push((
        "server with a secret, no proof (a legacy agent)",
        hello_for(&world, s),
    ));
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        let last = hello.identity_hmac_hex.pop().unwrap();
        hello
            .identity_hmac_hex
            .push(if last == '0' { '1' } else { '0' });
        cases.push(("wrong HMAC", hello));
    }
    {
        let mut hello = signed_hello(&world, s, SECRET_HEX, NONCE, now);
        hello.identity_hmac_hex = "zz".repeat(32);
        cases.push(("HMAC that is not hex", hello));
    }
    cases.push((
        "signed with another secret",
        signed_hello(&world, s, &"ab".repeat(32), NONCE, now),
    ));
    cases.push((
        "stale timestamp (125 s in the past, valid proof)",
        signed_hello(&world, s, SECRET_HEX, NONCE, now - 125),
    ));
    cases.push((
        "future timestamp (125 s ahead, valid proof)",
        signed_hello(&world, s, SECRET_HEX, NONCE, now + 125),
    ));
    cases.push((
        "a captured hello replayed an hour later (valid proof, old timestamp)",
        signed_hello(&world, s, SECRET_HEX, NONCE, now - 3600),
    ));
    cases.push(("timestamp 0", signed_hello(&world, s, SECRET_HEX, NONCE, 0)));
    cases.push((
        "timestamp at the edge of the integer range",
        signed_hello(&world, s, SECRET_HEX, NONCE, i64::MIN),
    ));
    cases.push((
        "the pinned-IP server with a secret and no proof",
        hello_for(&world, "s_secret_pinned"),
    ));

    let mut answers: Vec<(&str, grpc::Welcome)> = Vec::new();
    for (label, hello) in cases {
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("a refused hello is a Welcome, not a status");
        answers.push((label, stream.welcome().await));
    }
    let (first_label, first) = &answers[0];
    assert_eq!(
        first.admission,
        grpc::AdmissionStatus::Rejected as i32,
        "{first_label}"
    );
    for (label, welcome) in &answers {
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Rejected as i32,
            "{label}"
        );
        assert_eq!(
            prost::Message::encode_to_vec(welcome),
            prost::Message::encode_to_vec(first),
            "`{label}` must answer byte for byte what `{first_label}` answers: {welcome:?} vs {first:?}"
        );
    }
    for (label, welcome) in &answers {
        assert_eq!(
            welcome.rejection_reason,
            grpc::RejectionReason::InvalidCert as i32,
            "{label}: the uniform reason is the one that does not say 'no such server'"
        );
        assert_eq!(
            welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL,
            "{label}"
        );
    }
    // what the text must not say, whatever it says: that a server does not exist, has no secret
    // or what part of the proof failed
    let text = first.rejection_message.to_lowercase();
    for needle in [
        "not found",
        "unknown",
        "exist",
        "no secret",
        "hmac",
        "nonce",
        "timestamp",
        "expired",
        "replay",
    ] {
        assert!(!text.contains(needle), "the text names `{needle}`: {text}");
    }
    // none of them registered anything
    for server in ["s_secret", "s_secret_pinned"] {
        assert!(!world.app.state.agent_hub.is_online(world.id(server)).await);
    }
}

/// The answer is the same for every case, so the log is where the operator reads which it was:
/// the real cause and the server id, and nothing the peer chose (VEZHA-176).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_real_cause_of_an_identity_refusal_is_logged_with_the_server_id_only() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let unknown = Uuid::new_v4();
    let secret_server = world.id("s_secret");
    let mut wrong_proof = signed_hello(&world, "s_secret", SECRET_HEX, NONCE, now);
    wrong_proof.identity_hmac_hex = "ab".repeat(32);
    wrong_proof.hostname = "PEERHOST-marker".to_string();
    wrong_proof.session_id = "PEERSESSION-marker".to_string();
    let mut stale = signed_hello(&world, "s_secret", SECRET_HEX, NONCE, now - 600);
    stale.agent_version = "PEERVERSION-marker".to_string();
    let mut unknown_hello = default_hello(unknown);
    unknown_hello.hostname = "PEERHOST-marker".to_string();
    unknown_hello.identity_nonce_hex = "ee".repeat(16);
    unknown_hello.identity_hmac_hex = "cd".repeat(32);
    unknown_hello.identity_timestamp = now;
    for hello in [unknown_hello, wrong_proof, stale] {
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("open");
        assert_eq!(
            stream.welcome().await.rejection_message,
            UNIFORM_IDENTITY_REFUSAL
        );
    }
    let text = log.text();
    let about = |id: Uuid| -> Vec<String> {
        text.lines()
            .filter(|line| line.contains(&id.to_string()))
            .map(str::to_string)
            .collect()
    };
    let unknown_lines = about(unknown);
    assert_eq!(unknown_lines.len(), 1, "{unknown_lines:?}");
    assert!(unknown_lines[0].contains("WARN"), "{unknown_lines:?}");
    assert!(
        unknown_lines[0].contains("cause=\"unknown server\""),
        "the real cause: {unknown_lines:?}"
    );
    let secret_lines = about(secret_server);
    assert_eq!(secret_lines.len(), 2, "{secret_lines:?}");
    assert!(
        secret_lines
            .iter()
            .any(|l| l.contains("cause=\"proof does not match\"")),
        "{secret_lines:?}"
    );
    assert!(
        secret_lines
            .iter()
            .any(|l| l.contains("cause=\"timestamp outside the window\"")),
        "{secret_lines:?}"
    );
    // the line is the message, the server id and the cause: nothing a peer chose
    for (id, line) in unknown_lines
        .iter()
        .map(|line| (unknown, line))
        .chain(secret_lines.iter().map(|line| (secret_server, line)))
    {
        // a UUID is hex: the id is taken out first so that a run of its digits is not mistaken
        let line = line.replace(&id.to_string(), "<id>");
        for chosen in ["PEER", "abab", "cdcd", "eeee", "marker", &"ab".repeat(32)] {
            assert!(!line.contains(chosen), "`{chosen}` in the log line: {line}");
        }
        assert!(
            line.contains("rejecting Hello: identity not proven"),
            "{line}"
        );
    }
    assert!(!text.contains("PEERHOST") && !text.contains("PEERSESSION"));
    assert!(!text.contains("PEERVERSION"));
}

/// The text of the one answer to a hello whose identity was not proven (VEZHA-176).
const UNIFORM_IDENTITY_REFUSAL: &str = "[0x000C0016] identity verification failed (check the server id, the identity secret and the clock, or re-enrol the agent)";

/// Everything the peer can observe of a refused hello, as one string: the response headers, the
/// Welcome's bytes, what ends the stream and the trailers (VEZHA-176 QA).
async fn refusal_envelope(ingress: &Ingress, hello: grpc::Hello) -> String {
    let mut stream = ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("a refused hello is a Welcome, not a status");
    let mut headers: Vec<String> = stream
        .headers()
        .clone()
        .into_headers()
        .iter()
        // (the Date header is the server's clock, not part of the answer)
        .filter(|(k, _)| k.as_str() != "date")
        .map(|(k, v)| format!("{}={:?}", k.as_str(), v))
        .collect();
    headers.sort();
    let welcome = stream.welcome().await;
    // a refused hello's stream stays open until the client hangs up (as before this ticket):
    // nothing more arrives, and once the client half-closes the server ends it
    let after_welcome = match stream.next(Duration::from_millis(300)).await {
        Inbound::Silent => "silent".to_string(),
        other => format!("{other:?}"),
    };
    stream.close_send();
    let end = match stream.next(STEP).await {
        Inbound::Closed => format!("{after_welcome}, then closed"),
        Inbound::Failed(status) => format!("{after_welcome}, then failed {status:?}"),
        other => format!("{after_welcome}, then {other:?}"),
    };
    let mut trailers: Vec<String> = stream
        .trailers()
        .await
        .map(|t| {
            t.into_headers()
                .iter()
                .map(|(k, v)| format!("{}={:?}", k.as_str(), v))
                .collect()
        })
        .unwrap_or_default();
    trailers.sort();
    format!(
        "headers {headers:?}\nwelcome {:02x?}\nend {end}\ntrailers {trailers:?}",
        prost::Message::encode_to_vec(&welcome)
    )
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    values[values.len() / 2]
}

/// VEZHA-176 QA: not just the Welcome: the headers, the end of the stream and the trailers are
/// the same for every identity refusal too, including hellos with huge fields and timestamps at
/// the ends of the range; and the median latency of an unknown id is in the same class as that of
/// a wrong proof (the real wire: database round trip included; a loose band, not a benchmark).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_whole_wire_envelope_of_every_identity_refusal_is_the_same_and_as_fast() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let now = datetime::unix_now();
    let huge = |hello: grpc::Hello| {
        let mut hello = hello;
        hello.identity_hmac_hex = "ab".repeat(1 << 19);
        hello.identity_nonce_hex = "cd".repeat(1 << 19);
        hello.session_id = "s".repeat(1 << 20);
        hello.hostname = "h".repeat(1 << 19);
        hello
    };
    let mut max_ts = signed_hello(&world, "s_secret", SECRET_HEX, NONCE, i64::MAX);
    max_ts.identity_timestamp = i64::MAX;
    let cases: Vec<(&str, grpc::Hello)> = vec![
        ("unknown", default_hello(Uuid::new_v4())),
        (
            "unknown, signed",
            sign_hello(default_hello(Uuid::new_v4()), SECRET_HEX, NONCE, now),
        ),
        ("unknown, huge fields", huge(default_hello(Uuid::new_v4()))),
        ("unknown, i64::MAX", {
            let mut h = default_hello(Uuid::new_v4());
            h.identity_hmac_hex = "ab".repeat(32);
            h.identity_nonce_hex = NONCE.to_string();
            h.identity_timestamp = i64::MAX;
            h
        }),
        ("no proof", hello_for(&world, "s_secret")),
        (
            "wrong proof",
            signed_hello(&world, "s_secret", &"ab".repeat(32), NONCE, now),
        ),
        (
            "stale",
            signed_hello(&world, "s_secret", SECRET_HEX, NONCE, now - 3600),
        ),
        ("i64::MAX", max_ts),
        (
            "i64::MIN",
            signed_hello(&world, "s_secret", SECRET_HEX, NONCE, i64::MIN),
        ),
        ("huge fields", huge(hello_for(&world, "s_secret"))),
    ];
    let mut envelopes: Vec<(&str, String)> = Vec::new();
    for (label, hello) in &cases {
        envelopes.push((label, refusal_envelope(&ingress, hello.clone()).await));
    }
    let (first_label, first) = &envelopes[0];
    assert!(first.contains("silent, then closed"), "{first}");
    for (label, envelope) in &envelopes {
        assert_eq!(
            envelope, first,
            "`{label}` differs on the wire from `{first_label}`"
        );
    }

    // the latency class: the median of 25 interleaved rounds per case
    let timed: Vec<&str> = vec!["unknown", "wrong proof", "stale", "no proof"];
    let mut samples: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for _ in 0..25 {
        for wanted in &timed {
            let hello = cases.iter().find(|(l, _)| l == wanted).unwrap().1.clone();
            let begun = std::time::Instant::now();
            let mut stream = ingress
                .open_stream(Some(hello_message(hello)), &[])
                .await
                .expect("open");
            let _ = stream.welcome().await;
            samples
                .entry(wanted)
                .or_default()
                .push(begun.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let wrong = median(samples["wrong proof"].clone());
    for wanted in &timed {
        let m = median(samples[wanted].clone());
        eprintln!(
            "identity refusal latency, `{wanted}`: median {m:.2} ms ({:.2}x a wrong proof)",
            m / wrong
        );
        assert!(
            (0.33..=3.0).contains(&(m / wrong)),
            "`{wanted}`: {m:.2} ms against {wrong:.2} ms"
        );
    }
}

/// VEZHA-176 QA: the lookup decides the KEY, and the key is what makes an unknown id spend the
/// work of a known one. Against the real database, for each state of a server: an id that is not
/// a server and a server with a secret each compute the proof's MAC once under a real key (the
/// fixed dummy key for the first, the stored secret for the second) and make one comparison;
/// only a server WITHOUT a secret (the legacy rule) computes nothing. A lookup that sent an
/// unknown id straight to its refusal would show as a zero here, which the source scan of
/// `verify_hello_identity` (the dummy key is named in it) cannot tell.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_lookup_computes_the_proof_under_the_right_key_for_every_state_of_a_server() {
    use crate::grpc_modes::{HelloIdentity, IdentityCause, proof_work, verify_hello_identity};
    let world = World::create().await;
    let now = datetime::unix_now();
    let secret = hex::decode(SECRET_HEX).unwrap();
    let unknown = Uuid::new_v4();
    let bad = |server: Uuid| {
        let mut hello = default_hello(server);
        hello.identity_hmac_hex = "ab".repeat(32);
        hello.identity_nonce_hex = NONCE.to_string();
        hello.identity_timestamp = now;
        hello
    };
    proof_work::take();
    let outcome = verify_hello_identity(
        &world.db,
        unknown,
        &bad(unknown),
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    let work = proof_work::take();
    assert!(matches!(
        outcome,
        HelloIdentity::Refused(IdentityCause::UnknownServer)
    ));
    assert_eq!((work.macs, work.compares), (1, 1), "{work:?}");
    assert_eq!(work.last_key, crate::grpc_modes::UNKNOWN_SERVER_PROOF_KEY);

    let enrolled = world.id("s_secret");
    let outcome = verify_hello_identity(
        &world.db,
        enrolled,
        &bad(enrolled),
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    let work = proof_work::take();
    assert!(matches!(
        outcome,
        HelloIdentity::Refused(IdentityCause::ProofMismatch)
    ));
    assert_eq!((work.macs, work.compares), (1, 1), "{work:?}");
    assert_eq!(work.last_key, secret);

    let proven = signed_hello(&world, "s_secret", SECRET_HEX, NONCE, now);
    let outcome = verify_hello_identity(
        &world.db,
        enrolled,
        &proven,
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, HelloIdentity::Proven));
    assert_eq!(proof_work::take().macs, 1);

    // no secret, but SEEN (the seed stamps `last_seen_at` on every server without a secret): the
    // legacy admission, nothing computed
    let legacy = world.id("s_total");
    let outcome = verify_hello_identity(
        &world.db,
        legacy,
        &default_hello(legacy),
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, HelloIdentity::Legacy));
    assert_eq!(
        proof_work::take().macs,
        0,
        "no secret, seen: no proof is looked at"
    );

    // no secret and NEVER seen (VEZHA-158): refused, with its own cause, after the work of an
    // unknown id (one MAC under the fixed dummy key, one comparison)
    let never = world.id("s_360");
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{never}'"
        ))
        .await;
    let outcome = verify_hello_identity(
        &world.db,
        never,
        &bad(never),
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    let work = proof_work::take();
    assert!(matches!(
        outcome,
        HelloIdentity::Refused(IdentityCause::NoSecretNeverSeen)
    ));
    assert_eq!((work.macs, work.compares), (1, 1), "{work:?}");
    assert_eq!(work.last_key, crate::grpc_modes::UNKNOWN_SERVER_PROOF_KEY);
    // the same server once it HAS been seen is the legacy one again
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NOW() WHERE id = '{never}'"
        ))
        .await;
    let outcome = verify_hello_identity(
        &world.db,
        never,
        &default_hello(never),
        crate::grpc_modes::LegacyHelloPolicy::Admit,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, HelloIdentity::Legacy));
    assert_eq!(proof_work::take().macs, 0);
}

/// VEZHA-22 (finding A), `LEGACY_HELLO_POLICY`. `admit` (the default) admits a seen server that has
/// no identity secret and COUNTS the admission; `refuse` checks the same hello like an unknown server
/// (one MAC under the fixed dummy key, one comparison: the work of every other refusal) and refuses
/// it with its own logged cause. A server with a secret is not touched by either policy, a server
/// that was never seen is refused by both, and the answer on the wire is the one uniform refusal
/// (`identity_refusal`, pinned by `handshake_identity_matrix`: a `Refused` of any cause is that
/// answer. The admissions are counted on a counter THIS test created and scoped around its calls
/// (`LEGACY_HELLO_TEST_COUNTER`), exactly, and the outcome of each hello is asserted: the process-wide
/// counter is shared with every other test of the process and is never read here (VEZHA-22 TL notes
/// finding 5).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_legacy_hello_policy_decides_what_a_secretless_seen_server_gets() {
    use crate::grpc_modes::{
        HelloIdentity, IdentityCause, LEGACY_HELLO_TEST_COUNTER, LegacyHelloPolicy, proof_work,
        verify_hello_identity,
    };
    let world = World::create().await;
    let admissions = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted = || admissions.load(std::sync::atomic::Ordering::SeqCst);
    // every verification below runs with this test's own counter in scope
    let verify = |server: Uuid, hello: grpc::Hello, policy: LegacyHelloPolicy| {
        let (db, admissions) = (&world.db, admissions.clone());
        async move {
            LEGACY_HELLO_TEST_COUNTER
                .scope(
                    admissions,
                    verify_hello_identity(db, server, &hello, policy),
                )
                .await
                .unwrap()
        }
    };
    let now = datetime::unix_now();
    let legacy = world.id("s_total");
    let enrolled = world.id("s_secret");
    let bad = |server: Uuid| {
        let mut hello = default_hello(server);
        hello.identity_hmac_hex = "ab".repeat(32);
        hello.identity_nonce_hex = NONCE.to_string();
        hello.identity_timestamp = now;
        hello
    };

    // admit: the legacy admission, counted once on this test's own counter
    assert_eq!(counted(), 0);
    let outcome = verify(legacy, default_hello(legacy), LegacyHelloPolicy::Admit).await;
    assert!(matches!(outcome, HelloIdentity::Legacy));
    assert_eq!(
        counted(),
        1,
        "an admitted legacy hello was not counted once"
    );

    // refuse: the same server, the same hello, refused with the work of an unknown id
    proof_work::take();
    let outcome = verify(legacy, default_hello(legacy), LegacyHelloPolicy::Refuse).await;
    let work = proof_work::take();
    assert!(
        matches!(
            outcome,
            HelloIdentity::Refused(IdentityCause::LegacyRefused)
        ),
        "a legacy hello was admitted under `refuse`"
    );
    assert_eq!((work.macs, work.compares), (1, 1), "{work:?}");
    assert_eq!(work.last_key, crate::grpc_modes::UNKNOWN_SERVER_PROOF_KEY);
    // (a refusal is not an admission: this test's counter did not move)
    assert_eq!(
        counted(),
        1,
        "a refused legacy hello was counted as admitted"
    );

    // refuse changes nothing for a server that has a secret: a wrong proof is still a mismatch and a
    // good one is still proven
    let outcome = verify(enrolled, bad(enrolled), LegacyHelloPolicy::Refuse).await;
    assert!(matches!(
        outcome,
        HelloIdentity::Refused(IdentityCause::ProofMismatch)
    ));
    let proven = signed_hello(&world, "s_secret", SECRET_HEX, NONCE, now);
    let outcome = verify(enrolled, proven, LegacyHelloPolicy::Refuse).await;
    assert!(matches!(outcome, HelloIdentity::Proven));

    // a server that was never seen is refused by BOTH policies, with its own cause
    let never = world.id("s_360");
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = NULL WHERE id = '{never}'"
        ))
        .await;
    for policy in [LegacyHelloPolicy::Admit, LegacyHelloPolicy::Refuse] {
        let outcome = verify(never, default_hello(never), policy).await;
        assert!(
            matches!(
                outcome,
                HelloIdentity::Refused(IdentityCause::NoSecretNeverSeen)
            ),
            "{policy:?}"
        );
    }
    // an id that is no server: the same under both
    for policy in [LegacyHelloPolicy::Admit, LegacyHelloPolicy::Refuse] {
        let unknown = Uuid::new_v4();
        let outcome = verify(unknown, bad(unknown), policy).await;
        assert!(matches!(
            outcome,
            HelloIdentity::Refused(IdentityCause::UnknownServer)
        ));
    }
    // none of the later hellos (a secret, never seen, unknown) was a legacy admission
    assert_eq!(counted(), 1, "only the one legacy hello was admitted");
}

/// VEZHA-176 QA, the enrolment RPCs (leak audit): the texts our own handlers answer are NOT
/// touched by the layer that replaces tonic's decoder text (the answers to an unknown code, an id
/// that is not a UUID and a token that was never issued stay what they were), and an
/// undecodable request is told apart from them by the fixed text only.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_decode_text_layer_leaves_the_texts_of_the_handlers_alone() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let status = client
        .join_with_otp(grpc::JoinWithOtpRequest {
            otp: "000000".to_string(),
            cluster_id: Uuid::new_v4().to_string(),
            hostname: "h".to_string(),
            os: "linux".to_string(),
            ..Default::default()
        })
        .await
        .expect_err("no such code");
    assert_eq!(status.message(), "[0x000C0002] Invalid or expired OTP");
    let status = client
        .join_with_otp(grpc::JoinWithOtpRequest {
            otp: "000000".to_string(),
            cluster_id: "not-a-uuid".to_string(),
            hostname: "h".to_string(),
            os: "linux".to_string(),
            ..Default::default()
        })
        .await
        .expect_err("not a uuid");
    assert_eq!(status.message(), "[0x000C000C] invalid cluster_id");
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: "never-issued".to_string(),
            ..Default::default()
        })
        .await
        .expect_err("no such token");
    assert_eq!(status.message(), "[0x000C0004] Invalid bootstrap token");
    let status = client
        .raw("/vezha.v1.Enrollment/JoinWithOtp", vec![0xff; 5])
        .await
        .expect_err("not a request");
    assert_eq!(status.message(), "[0x000C0017] request could not be read");
}

/// VEZHA-176 QA: a server id that is not a UUID (NUL, non-ASCII, an ANSI escape, a forged log
/// line, a megabyte) gets ONE answer, and none of its bytes reach the server log; an id that is a
/// UUID in another spelling is the same server as its hyphenated form.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_id_that_is_not_a_uuid_gets_one_answer_and_never_reaches_the_log() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let secret_server = world.id("s_secret");
    let hostile: Vec<String> = vec![
        String::new(),
        "\0".to_string(),
        format!("{secret_server}\0"),
        format!("\0{secret_server}"),
        "caf\u{e9}-\u{fc}n\u{ef}c\u{f6}d\u{e9}-\u{2713}-QAMARK1".to_string(),
        "\u{1b}[31mQAMARK2\u{1b}[0m\n2026-01-01T00:00:00Z ERROR forged: QAMARK2".to_string(),
        format!("{secret_server}\nQAMARK3"),
        "A".repeat(1 << 20),
        "not-a-uuid-QAMARK4".to_string(),
    ];
    let mut answers = Vec::new();
    for id in &hostile {
        let mut hello = default_hello(Uuid::nil());
        hello.server_id = id.clone();
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("a refused hello is a Welcome");
        answers.push(prost::Message::encode_to_vec(&stream.welcome().await));
    }
    for (id, answer) in hostile.iter().zip(&answers) {
        assert_eq!(
            answer,
            &answers[0],
            "the id {:?} is answered differently",
            id.chars().take(20).collect::<String>()
        );
    }
    let welcome = <grpc::Welcome as prost::Message>::decode(&answers[0][..]).unwrap();
    assert_eq!(welcome.rejection_message, "Invalid server_id");
    let text = log.text();
    for marker in ["QAMARK", "forged", "\u{2713}", "caf\u{e9}"] {
        assert!(!text.contains(marker), "`{marker}` reached the server log");
    }
    // the same server in the other spellings of a UUID that the parser accepts: for a server
    // with a secret that is the uniform refusal (nothing new is learned)
    for spelling in [
        secret_server.simple().to_string(),
        format!("{{{secret_server}}}"),
        secret_server.urn().to_string(),
        secret_server.hyphenated().to_string().to_uppercase(),
    ] {
        let mut hello = default_hello(Uuid::nil());
        hello.server_id = spelling.clone();
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("open");
        assert_eq!(
            stream.welcome().await.rejection_message,
            UNIFORM_IDENTITY_REFUSAL,
            "{spelling}"
        );
    }
}

/// VEZHA-176 QA (the mid-stream read error of `run_agent_loop` for an AUTHENTICATED peer, log
/// only): whatever bytes a connected agent sends after its hello, the log line about the failed
/// read is one line, holds no control character (no newline, no ANSI escape) and none of the
/// bytes the peer sent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_mid_stream_read_failure_is_one_clean_log_line() {
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut garbage: Vec<Vec<u8>> = vec![
        vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        b"\x1b[31mQAMARK-ANSI\x1b[0m\n2026-01-01T00:00:00Z ERROR forged line QAMARK-FORGED"
            .to_vec(),
        // a hostname field (tag 0x12 of Hello is not the point): a length-delimited field that is
        // not valid UTF-8 inside a telemetry-shaped message, then a cut-off field
        vec![0x0a, 0x7f, 0xc3, 0x28, 0xa0, 0xa1, 0xff],
        vec![0x0a, 80, b'Q', b'A', b'M', b'A', b'R', b'K'],
    ];
    let mut oversized = vec![0x0a, 0x80, 0x80, 0x80, 0x03];
    oversized.extend(vec![b'x'; 5 * 1024 * 1024]);
    garbage.push(oversized);
    let mut ids = Vec::new();
    for (at, bytes) in garbage.into_iter().enumerate() {
        // a legacy server per round, so that the lines about it are told apart
        let name = ["s_total", "s_360", "s_720", "s_bogus", "s_nolic"][at];
        let server = world.id(name);
        ids.push(server);
        let mut stream = ingress
            .open_stream(Some(hello_message(hello_for(&world, name))), &[])
            .await
            .expect("open");
        assert_eq!(
            stream.welcome().await.admission,
            grpc::AdmissionStatus::Admitted as i32,
            "{name}"
        );
        stream.send_raw(bytes).await;
        // the server ends the stream after the failed read
        let ended = tokio::time::timeout(STEP, async {
            while matches!(
                stream.next(Duration::from_millis(200)).await,
                Inbound::Message(_) | Inbound::Silent
            ) {}
        })
        .await;
        assert!(ended.is_ok(), "{name}: the stream ended");
        drop(stream);
    }
    // the log is written by the server's tasks: give the last of them a moment
    tokio::time::sleep(Duration::from_millis(300)).await;
    let text = log.text();
    for (at, server) in ids.iter().enumerate() {
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(&server.to_string()) && l.contains("read failed"))
            .collect();
        eprintln!("mid-stream failure {at}: {lines:?}");
        assert_eq!(lines.len(), 1, "round {at}: {lines:?}");
        assert!(
            !lines[0].chars().any(|c| c.is_control()),
            "round {at}: a control character in {:?}",
            lines[0]
        );
        for marker in ["QAMARK", "forged"] {
            assert!(!lines[0].contains(marker), "round {at}: {}", lines[0]);
        }
    }
    assert!(!text.contains("QAMARK"), "a byte of the peer in the log");
    // and no line of the log is a forged one
    assert!(!text.lines().any(|l| l.contains("forged line")));
}

fn geo_entries() -> Vec<(&'static str, GeoRecord)> {
    let rec = |continent, country, subdivision, city| GeoRecord {
        continent,
        country,
        subdivision,
        city,
    };
    vec![
        ("127.0.0.0/8", rec("EU", "RU", "MOW", "Moscow")),
        ("192.0.2.0/24", rec("EU", "RU", "MOW", "Moscow")),
        ("198.51.100.0/24", rec("EU", "DE", "BY", "Munich")),
        ("203.0.113.0/24", rec("NA", "US", "CA", "San Francisco")),
        ("100.64.0.0/16", rec("AS", "CN", "BJ", "Beijing")),
        ("100.65.0.0/16", rec("AS", "KP", "", "Pyongyang")),
        ("100.66.0.0/16", rec("EU", "FR", "IDF", "Paris")),
    ]
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_geo_matrix() {
    let world = World::create().await;
    world.seed_geo_rules().await;
    let reader = Arc::new(build_geoip(&geo_entries()));
    // the hand-built database answers like a real one for the three ways the code reads it
    {
        let city: maxminddb::geoip2::City = reader
            .lookup("198.51.100.7".parse().unwrap())
            .expect("lookup")
            .decode()
            .expect("decode")
            .expect("a record");
        assert_eq!(city.country.iso_code, Some("DE"));
        assert_eq!(city.continent.code, Some("EU"));
        assert_eq!(
            city.subdivisions.first().and_then(|s| s.iso_code),
            Some("BY")
        );
        assert_eq!(city.city.names.english, Some("Munich"));
    }
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: Some(reader),
            nats: None,
            redis: None,
        },
    )
    .await;
    let mut rows: Vec<String> = Vec::new();
    // VEZHA-161: the address of a hello is the loopback peer (RU in this database), or, from a
    // trusted proxy (loopback is one by default), the right-most untrusted `x-forwarded-for`
    // entry. `claim` is the agent's own `agent_public_ip`, which decides NOTHING any more:
    // the rows that used to be driven by it are driven by the proxy header now (`behind`), and
    // the rows that pin that the claim is ignored keep sending it.
    let add = |label: &'static str,
               server: &'static str,
               claim: &'static str,
               xff: Option<&'static str>| {
        let world = &world;
        let ingress = &ingress;
        async move {
            let mut hello = default_hello(world.id(server));
            hello.agent_public_ip = claim.to_string();
            let metadata: Vec<(&str, &str)> =
                xff.map(|v| ("x-forwarded-for", v)).into_iter().collect();
            hello_row(world, ingress, label, server, hello, &metadata).await
        }
    };
    let behind = |label: &'static str, server: &'static str, address: &'static str| {
        add(label, server, "", Some(address))
    };
    // the loopback peer is RU in this database, RU is blocked globally ('Ingress')
    rows.push(
        add(
            "no claim, no header: the PEER (loopback, mapped to RU) decides",
            "s_total",
            "",
            None,
        )
        .await,
    );
    rows.push(behind("address in DE, no owner block", "s_total", "198.51.100.7").await);
    rows.push(
        behind(
            "address in RU: global block type Ingress",
            "s_total",
            "192.0.2.5",
        )
        .await,
    );
    rows.push(
        behind(
            "address in CN: global block type Total",
            "s_total",
            "100.64.1.1",
        )
        .await,
    );
    rows.push(
        behind(
            "address in KP: global block type Business (not the ingress's)",
            "s_total",
            "100.65.1.1",
        )
        .await,
    );
    rows.push(behind("address in FR", "s_total", "100.66.0.9").await);
    rows.push(
        behind(
            "address in no database record at all (no rule can be judged: refused, fail closed)",
            "s_total",
            "8.8.8.8",
        )
        .await,
    );
    rows.push(
        behind(
            "address is IPv6 in an IPv4 database (the lookup fails: refused, fail closed)",
            "s_total",
            "2001:db8::1",
        )
        .await,
    );
    rows.push(
        add(
            "claim garbage, no header: ignored, the peer (RU) decides",
            "s_total",
            "999.1.1.1",
            None,
        )
        .await,
    );
    rows.push(behind("owner block Country US", "s_geo", "203.0.113.9").await);
    rows.push(
        behind(
            "owner block Subdivision BY (address in DE/BY)",
            "s_geo",
            "198.51.100.7",
        )
        .await,
    );
    rows.push(
        behind(
            "owner block City `Paris` (address in FR)",
            "s_geo",
            "100.66.0.9",
        )
        .await,
    );
    rows.push(
        behind(
            "owner with blocks, address in KP: no owner block, no ingress block",
            "s_geo",
            "100.65.1.1",
        )
        .await,
    );
    rows.push(
        behind(
            "owner block Continent AS (address in KP, AS)",
            "s_geo2",
            "100.65.1.1",
        )
        .await,
    );
    rows.push(
        behind(
            "owner block Country `de` in lower case (the code is compared as typed)",
            "s_geo2",
            "198.51.100.7",
        )
        .await,
    );
    rows.push(
        add(
            "x-forwarded-for only: DE",
            "s_total",
            "",
            Some("198.51.100.7"),
        )
        .await,
    );
    rows.push(
        add(
            "x-forwarded-for chain, first entry RU, last entry DE: the right-most untrusted entry (DE) counts",
            "s_total",
            "",
            Some("192.0.2.1, 198.51.100.7"),
        )
        .await,
    );
    rows.push(
        add(
            "x-forwarded-for first entry garbage: only the right-most untrusted entry (DE) is read",
            "s_total",
            "",
            Some("garbage, 198.51.100.7"),
        )
        .await,
    );
    rows.push(add("SPOOF: the agent is in RU (header) and says it is in DE: the claim is ignored, RU decides", "s_total", "198.51.100.7", Some("192.0.2.1")).await);
    let mut text_rows = rows;

    // no GeoIP database configured at all, with rules configured: refused (fail closed)
    let no_geo = Ingress::start(&world.app.state).await;
    {
        let mut hello = default_hello(world.id("s_geo"));
        hello.agent_public_ip = "203.0.113.9".to_string();
        text_rows.push(
            hello_row(
                &world,
                &no_geo,
                "NO GeoIP database loaded, rules configured: refused (fail closed)",
                "s_geo",
                hello,
                &[],
            )
            .await,
        );
    }
    // the block tables cannot be read: refused (fail closed)
    world
        .exec("DROP TABLE geo_blocks; DROP TABLE global_geo_blocks;")
        .await;
    {
        let mut hello = default_hello(world.id("s_geo"));
        hello.agent_public_ip = "203.0.113.9".to_string();
        text_rows.push(
            hello_row(
                &world,
                &ingress,
                "the geo block tables are unreadable (dropped): refused (fail closed)",
                "s_geo",
                hello,
                &[],
            )
            .await,
        );
    }
    let text = format!(
        "gRPC AgentControl: geo blocks, over a GeoIP database built by the test (7 IPv4 prefixes,\n\
         `build_geoip`). VEZHA-161: the country comes from the address the INGRESS resolves: the\n\
         gRPC peer, or, when the peer is a trusted proxy (`TRUSTED_PROXY_CIDRS`, default loopback +\n\
         RFC 1918 + ULA, so the test's loopback peer is one), the right-most `x-forwarded-for` entry\n\
         that is not a trusted proxy. The agent's own `agent_public_ip` decides nothing. A blocked\n\
         agent is ADMITTED with ingest=Ignore and reason GeoBlocked; a hello whose check cannot be\n\
         made while rules are configured is REFUSED with the fixed status `Unavailable`\n\
         `[0x000C0019]` (no database, no address, an address the database does not know, IPv6\n\
         against an IPv4 database, unreadable block tables).\n\
         Blocks: global Ingress RU, global Total CN, global Business KP (ignored), global level\n\
         Planet (matches nothing); owner_geo: Country US, Subdivision BY, City Paris;\n\
         owner_geo2: Continent AS, Country de.\n\n{}",
        text_rows.join("\n\n")
    );
    record("handshake_geo_matrix", &world.norm().text(&text));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_second_stream_for_one_server_evicts_the_first() {
    // VEZHA-175 (spec BR-022). This FLIPS the pin of `duplicate_connection_and_reconnect`, which
    // recorded that the old stream was never told, stayed open and overwrote the new stream's
    // telemetry. Suite 5 owns the old stream's cleanup (it must not deregister the NEW one:
    // VEZHA-153, `a_reconnecting_agent_stays_online_when_its_old_stream_ends`).
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let old = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    old.send_telemetry({
        let mut t = sample_telemetry(server);
        t.seq = 1;
        t
    })
    .await;
    wait_sample(&hub, server, 1).await;
    let new = FakeAgent::connect(&ingress, server, AgentScript::Failing).await;
    let admitted_second = new.welcome.admission == grpc::AdmissionStatus::Admitted as i32;
    // the old stream is told it was replaced, with the reason, and its stream then ends
    let reason = old
        .wait_for("the eviction notice", 0, STEP, |r| match r {
            Received::SessionEvicted(reason) => Some(reason.clone()),
            _ => None,
        })
        .await;
    within("the evicted stream to end", STEP, async {
        while !old.stream_ended() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let old_notices = old
        .received()
        .iter()
        .filter(|r| matches!(r, Received::SessionEvicted(_)))
        .count();
    assert_eq!(old_notices, 1, "exactly one SessionEvicted");
    // commands go to the NEWEST registration (Failing answers success=false, Obliging success)
    let routed_to_new = within(
        "a command to be answered by the second stream",
        STEP,
        async {
            loop {
                match hub.send_command(server, 10, Default::default()).await {
                    Ok(result) if !result.success => return true,
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        },
    )
    .await;
    assert!(
        routed_to_new,
        "a command sent by the hub was not answered by the newest stream"
    );
    let old_commands: usize = old
        .received()
        .iter()
        .filter(|r| matches!(r, Received::Command { .. }))
        .count();
    // the NEW stream is told nothing: everything it received is a command the hub sent it
    let new_only_commands = new
        .received()
        .iter()
        .all(|r| matches!(r, Received::Command { .. }));
    assert!(new_only_commands, "{:?}", new.received());
    // the new stream's sample is the one the hub holds; the evicted stream is gone and the
    // hub keeps refusing its generation (agent_hub_tests)
    let mut from_new = sample_telemetry(server);
    from_new.seq = 100;
    new.send_telemetry(from_new).await;
    wait_sample(&hub, server, 100).await;
    let new_still_open = !new.stream_ended();
    // (VEZHA-183: one assert per condition, each with its message; a failure names the condition)
    assert!(
        admitted_second,
        "the second hello of a server that is already connected was not admitted"
    );
    assert_eq!(
        old_commands, 0,
        "the evicted stream received a command: the hub routed it to the OLD registration"
    );
    assert!(
        new_still_open,
        "the new stream was ended by the server (the eviction cancelled the wrong stream)"
    );
    // the cleanup of the evicted stream runs and leaves the new registration alone
    within("the evicted stream's cleanup", STEP, async {
        while hub.stream_cleanups() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(hub.is_online(server).await);
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(100));

    // the reconnect, recorded: a Hello for the same server while the first is open is
    // admitted, there is ONE hub entry (server count stays 1), and the row's last_ip /
    // version are overwritten by the later hello
    let connected = hub.connected_count().await;
    assert_eq!(connected, 1);
    let text = format!(
        "gRPC AgentControl: a second stream for one server while the first is open\n\
         (an agent reconnecting before the old stream is torn down, or a second agent with the\n\
         same id on a server without an identity secret).\n\n\
         second hello admitted: {admitted_second}\n\
         hub entries for the server: {connected} (the newest registration replaces the old one)\n\
         a command sent by the hub goes to: the newest stream ({routed_to_new}); the old stream received {old_commands} commands\n\
         old stream told that it was replaced (SessionEvicted, spec BR-022): {old_notices} time, reason {reason:?}\n\
         old stream ended by the server (its read loop is cancelled): {old_ended}\n\
         new stream told anything: {new_told}; new stream still open: {new_still_open}\n\
         telemetry of the OLD stream can no longer overwrite the hub's sample of the NEW stream: the stream is ended, and a late sample of its generation is refused (agent_hub_tests)\n\
         a FOURTH replacement of one server within a minute is NOT an eviction (flap breaker, at most 3 per 60 s per server): see two_live_processes_with_one_server_id_stop_evicting_each_other_after_three_evictions\n\
         the old stream's cleanup leaves the NEW registration alone (VEZHA-153): see suite 5, a_reconnecting_agent_stays_online_when_its_old_stream_ends\n",
        old_ended = old.stream_ended(),
        new_told = !new_only_commands,
    );
    record("duplicate_connection", &text);
    drop(old);
    drop(new);
}

/// Waits until `agent`'s stream has been ended by the server.
async fn wait_stream_ended(what: &str, agent: &FakeAgent) {
    within(what, STEP, async {
        while !agent.stream_ended() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// How many eviction notices `agent` has received.
fn notices_of(agent: &FakeAgent) -> usize {
    agent
        .received()
        .iter()
        .filter(|r| matches!(r, Received::SessionEvicted(_)))
        .count()
}

/// Waits until the hub's registration of `server` is newer than `than`.
async fn wait_generation_after(hub: &Hub, server: Uuid, than: u64) -> u64 {
    within("the hub to register the newer stream", STEP, async {
        loop {
            match hub.current_generation(server).await {
                Some(generation) if generation > than => return generation,
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_live_processes_with_one_server_id_stop_evicting_each_other_after_three_evictions() {
    // VEZHA-175. Two live processes present one server id (a cloned machine, a server without an
    // identity secret). The REAL agent returns Ok(()) on SessionEvicted and reconnects after a
    // fixed 5 s (agent/src/grpc/stream.rs, run_agent_loop), so without a breaker each process would
    // evict the other every ~5 s for ever. Here the two processes reconnect at once, the same thing
    // for the hub. The hub evicts three times per minute and then keeps today's behaviour: the
    // newer registration owns the hub entry, the older stream is neither told nor cancelled, and
    // its telemetry cannot overwrite the newer one's.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut current = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut generation = hub.current_generation(server).await.expect("registered");
    let mut evicted_streams = Vec::new();
    for n in 1..=3 {
        let next = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
        generation = wait_generation_after(&hub, server, generation).await;
        wait_stream_ended(
            &format!("eviction {n}: the replaced stream to end"),
            &current,
        )
        .await;
        assert_eq!(notices_of(&current), 1, "eviction {n}");
        assert_eq!(
            notices_of(&next),
            0,
            "eviction {n}: the new stream is told nothing"
        );
        evicted_streams.push(std::mem::replace(&mut current, next));
    }
    // the fourth replacement within the minute: not an eviction
    let fourth = FakeAgent::connect(&ingress, server, AgentScript::Failing).await;
    generation = wait_generation_after(&hub, server, generation).await;
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert!(
        !current.stream_ended() && notices_of(&current) == 0,
        "the fourth replacement evicted its incumbent: the breaker did not hold"
    );
    assert!(!fourth.stream_ended());
    // the newer registration owns the hub: commands go to it (Failing answers success=false)
    let answer = hub
        .send_command(server, 10, Default::default())
        .await
        .expect("a command to the newest stream");
    assert!(!answer.success, "{answer:?}");
    assert!(hub.is_online(server).await);
    // the unevicted stream's telemetry cannot overwrite the newest stream's sample
    let mut from_newest = sample_telemetry(server);
    from_newest.seq = 100;
    fourth.send_telemetry(from_newest).await;
    wait_sample(&hub, server, 100).await;
    for seq in 2..8 {
        let mut stale = sample_telemetry(server);
        stale.seq = seq;
        current.send_telemetry(stale).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert_eq!(
        hub.latest_telemetry(server).await.map(|t| t.seq),
        Some(100),
        "an unevicted older stream overwrote the newest stream's sample"
    );

    // after a quiet minute the breaker has reset: the next duplicate evicts its incumbent again
    // (the clock is moved in steps shorter than the h2 keep-alive timeout)
    for _ in 0..4 {
        jump_clock(Duration::from_secs(16)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let fifth = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_generation_after(&hub, server, generation).await;
    wait_stream_ended("the fourth stream to be evicted after the reset", &fourth).await;
    assert_eq!(notices_of(&fourth), 1);
    assert_eq!(notices_of(&fifth), 0);
    assert!(hub.is_online(server).await);
    drop((evicted_streams, current, fifth));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_streams_the_breaker_refused_are_told_to_reconnect_when_the_owning_stream_ends() {
    // VEZHA-175 TL review. The flap breaker leaves two live duplicates connected and refused (never
    // told). When the stream that owns the server ends, nobody is registered and the survivors would
    // stay unroutable until their process restarts (measured: a terminal never worked again). The
    // hub now tells them: they reconnect (the real agent after 5 s) as FIRST registrations, which
    // cost the breaker nothing, and the server is routable again.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut current = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut generation = hub.current_generation(server).await.expect("registered");
    let mut evicted_streams = Vec::new();
    for n in 1..=3 {
        let next = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
        generation = wait_generation_after(&hub, server, generation).await;
        wait_stream_ended(&format!("eviction {n}"), &current).await;
        evicted_streams.push(std::mem::replace(&mut current, next));
    }
    // two more live duplicates: each replacement is refused, the streams stay open and untold
    let survivor_a = current;
    let survivor_b = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    generation = wait_generation_after(&hub, server, generation).await;
    let mut owner = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_generation_after(&hub, server, generation).await;
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert!(
        !survivor_a.stream_ended() && !survivor_b.stream_ended(),
        "the breaker did not hold"
    );
    assert_eq!((notices_of(&survivor_a), notices_of(&survivor_b)), (0, 0));

    // the owner's process dies
    owner.disconnect();
    for (name, survivor) in [("A", &survivor_a), ("B", &survivor_b)] {
        wait_stream_ended(
            &format!("survivor {name} to be told to reconnect"),
            survivor,
        )
        .await;
        assert_eq!(notices_of(survivor), 1, "survivor {name}");
        assert!(
            survivor.received().iter().any(|r| matches!(
                r,
                Received::SessionEvicted(reason)
                    if reason == crate::grpc_modes::SESSION_EVICTED_OWNER_ENDED_REASON
            )),
            "survivor {name}: the reason"
        );
    }
    within("the hub to hold no registration", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // one survivor reconnects as the real agent does: a FIRST registration, nobody evicted, the
    // breaker's allowance untouched (still the three evictions of the start)
    let entries = hub.eviction_log_entries();
    let back = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    assert_eq!(notices_of(&back), 0);
    assert_eq!(hub.eviction_log_entries(), entries);
    let answer = hub
        .send_command(server, 10, Default::default())
        .await
        .expect("a command reaches the reconnected agent");
    assert!(answer.success, "{answer:?}");
    assert_eq!(hub.refused_streams_len(), 0);
    drop((evicted_streams, survivor_a, survivor_b, owner, back));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_call_cancelled_while_its_registration_is_being_made_leaves_no_registration_behind() {
    // VEZHA-175 TL review (QA minor 3). The registration is inserted into the hub before the
    // handler has returned its response; tonic drops the handler future when the client resets the
    // call. A handler that was dropped after the insert left a registration with a dead channel
    // (the server showed online and every command failed) until the agent's next registration.
    // Here the call is parked inside `register` (a reader holds the tunnel registry, so the sweep
    // of the registration waits), the client resets it, and only then is the registry released.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let hold = hub.hold_tunnel_registry().await;
    let channel = ingress.channel().await;
    let connecting = tokio::spawn(async move {
        FakeAgent::connect_on(
            channel,
            super::fake_agent::default_hello(server),
            AgentScript::Obliging,
            server,
        )
        .await
    });
    wait_online(&hub, server).await; // inserted: the handler is parked at the sweep
    connecting.abort(); // the client resets the call
    let _ = connecting.await;
    tokio::time::sleep(Duration::from_millis(500)).await; // (the server notices the reset, bounded)
    drop(hold);
    within("the abandoned registration to go", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(hub.connected_count().await, 0);
    // and the agent can register again, as the first registration
    let again = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    assert_eq!(notices_of(&again), 0);
}

/// Fills the outbound channel of `server`'s stream: the agent has stopped reading (the real h2
/// window of its stream is shut), so the hub's sends pile up until the channel has no room. Every
/// send here finds room (the loop stops at the moment there is none), so none of them waits.
async fn fill_the_channel_of_a_stuck_agent(hub: &Hub, server: Uuid) {
    within("the channel of the stuck agent to fill up", STEP, async {
        while hub
            .agent_channel_room(server)
            .await
            .is_some_and(|room| room > 0)
        {
            hub.send_terminal_data(server, "flood", vec![0u8; 1024], 1)
                .await
                .expect("a send into a channel with room");
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_stops_reading_fails_its_caller_at_the_bound_and_loses_its_stream() {
    // VEZHA-200 on a REAL h2 stream: the agent holds its connection (the transport answers its
    // pings) but does not read, the window of its stream closes, the 2048-message channel of the
    // backend fills up, and the next send waits for room. At the bound the caller fails with the
    // "not connected" error, the registration is dropped, the stream task ends and runs its
    // cleanup; the agent that reads again finds the end of its stream and can register again.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_agent_send_timeout(Duration::from_millis(400));
    let server = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let cleanups = hub.stream_cleanups();
    agent.stop_reading();
    fill_the_channel_of_a_stuck_agent(&hub, server).await;
    assert!(
        hub.is_online(server).await,
        "a full channel alone drops nothing"
    );

    // the caller waits for room and fails when no message was taken for the whole bound
    let error = hub
        .send_terminal_data(server, "flood", vec![1], 1)
        .await
        .expect_err("a send to a stuck agent must fail");
    assert_eq!(error, crate::grpc_modes::AGENT_STUCK_ERROR);
    assert!(
        !hub.is_online(server).await,
        "the stuck stream is still registered"
    );
    // the later callers fail at once
    let again = hub
        .fire_command(server, 9, std::collections::HashMap::new())
        .await
        .expect_err("nobody is registered");
    assert!(again.contains("not connected"), "{again}");
    // the stream task of the dropped stream ends and runs its own cleanup
    within(
        "the stream task of the stuck agent to clean up",
        STEP,
        async {
            while hub.stream_cleanups() < cleanups + 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
    assert_eq!(hub.connected_count().await, 0);

    // the agent reads again: what was queued, then the end of its stream
    agent.start_reading();
    wait_stream_ended("the stuck agent to find the end of its stream", &agent).await;
    // and it registers again as a first registration, routed as usual
    let again = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    assert!(
        hub.send_command(server, 9, std::collections::HashMap::new())
            .await
            .is_ok()
    );
    drop(again);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_slow_agent_that_reads_again_inside_the_bound_keeps_its_stream() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    // generous: this bound is never meant to fire in this test
    hub.set_agent_send_timeout(Duration::from_secs(60));
    let server = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let cleanups = hub.stream_cleanups();
    agent.stop_reading();
    fill_the_channel_of_a_stuck_agent(&hub, server).await;
    // a caller waits for room; the agent reads again (the event the wait ends on)
    let waiting = {
        let hub = hub.clone();
        tokio::spawn(async move { hub.send_terminal_data(server, "late", vec![9], 1).await })
    };
    tokio::task::yield_now().await;
    agent.start_reading();
    let sent = within(
        "the waiting send to get in once the agent reads",
        STEP,
        waiting,
    )
    .await
    .expect("the send task");
    assert_eq!(sent, Ok(()));
    assert!(hub.is_online(server).await, "a reading agent was dropped");
    assert!(!agent.stream_ended());
    assert_eq!(hub.stream_cleanups(), cleanups);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_panic_in_the_stream_task_still_deregisters_the_agent() {
    // VEZHA-200: the task that owns a stream's whole life panics while it handles a message; the
    // drop guard still runs the cleanup, so the server is not left online with a dead channel,
    // and the agent (whose stream ends with the task) registers again.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let cleanups = hub.stream_cleanups();
    hub.panic_on_next_telemetry();
    agent.send_telemetry(sample_telemetry(server)).await;
    within("the cleanup of the panicked stream task", STEP, async {
        while hub.stream_cleanups() < cleanups + 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(!hub.is_online(server).await, "the registration leaked");
    assert_eq!(hub.connected_count().await, 0);
    assert!(hub.latest_telemetry(server).await.is_none());
    wait_stream_ended("the agent to find its stream ended", &agent).await;
    // it registers again (the planted panic fires only on the next sample of a stream, and the
    // new stream sends none)
    let again = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    assert_eq!(hub.connected_count().await, 1);
    drop(again);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unevicted_older_stream_neither_overwrites_the_sample_nor_publishes_to_redis_or_nats() {
    // VEZHA-175 (VEZHA-200 part 1): telemetry is stored AND published (Redis `SET`, NATS
    // `vezha.telemetry.accepted`) only by the stream the hub holds. The only way an older stream
    // is still alive and sending is the flap breaker: the fifth stream of a minute replaces the
    // fourth without evicting it.
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let redis = crate::redis_stub::RedisStub::start().await;
    let ingress_nats = async_nats::connect(nats.url()).await.expect("NATS client");
    let ingress_redis = crate::redis_stub::cache_at(redis.url()).await;
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_nats)),
            redis: Some(ingress_redis),
        },
    )
    .await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let key = format!("vezha:telemetry:{server}");
    let mut generation = 0;
    let mut agents = Vec::new();
    for _ in 0..4 {
        agents.push(FakeAgent::connect(&ingress, server, AgentScript::Obliging).await);
        generation = wait_generation_after(&hub, server, generation).await;
    }
    for evicted in &agents[..3] {
        wait_stream_ended("an evicted stream to end", evicted).await;
    }
    let stale = agents.pop().expect("the fourth stream");
    let newest = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_generation_after(&hub, server, generation).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !stale.stream_ended(),
        "the fifth replacement evicted the fourth"
    );

    let accepted = || nats.published_on("vezha.telemetry.accepted");
    let mut first = sample_telemetry(server);
    first.seq = 100;
    newest.send_telemetry(first).await;
    wait_sample(&hub, server, 100).await;
    within("the newest sample to be published", STEP, async {
        while accepted().is_empty() || redis.set_count(&key) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!((accepted().len(), redis.set_count(&key)), (1, 1));

    // the older stream, still open, sends a burst; the newest stream sends one more after it
    for seq in 1..=10 {
        let mut s = sample_telemetry(server);
        s.seq = seq;
        stale.send_telemetry(s).await;
    }
    let mut last = sample_telemetry(server);
    last.seq = 101;
    newest.send_telemetry(last).await;
    wait_sample(&hub, server, 101).await;
    within("the second newest sample to be published", STEP, async {
        while accepted().len() < 2 || redis.set_count(&key) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert_eq!(hub.latest_telemetry(server).await.map(|t| t.seq), Some(101));
    assert_eq!(
        accepted().len(),
        2,
        "the older stream published to NATS: {:?}",
        accepted()
            .iter()
            .map(|p| p.json()["seq"].clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        redis.set_count(&key),
        2,
        "the older stream published to Redis"
    );
    let seqs: Vec<u64> = accepted()
        .iter()
        .map(|p| p.json()["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, vec![100, 101]);
    drop((agents, stale, newest));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn concurrent_duplicate_connections_and_stream_ends_leave_nothing_behind() {
    // VEZHA-175 stress through the real ingress: several servers, each with agents that keep
    // connecting while the previous stream is open (evicting it) and some that end by themselves.
    // Every stream's cleanup must run (an evicted stream's loop is cancelled, not leaked), and
    // when everything is closed the hub is empty.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let servers = [world.id("s_total"), world.id("s_360"), world.id("s_720")];
    const ROUNDS: usize = 8;
    let mut all = Vec::new();
    let runs = servers.map(|server| {
        let ingress = &ingress;
        async move {
            let mut streams = Vec::new();
            let mut previous: Option<FakeAgent> = None;
            for round in 0..ROUNDS {
                let agent = FakeAgent::connect(ingress, server, AgentScript::Obliging).await;
                if round % 3 == 2 {
                    // this one ends by itself before the next connects
                    if let Some(mut old) = previous.take() {
                        old.disconnect();
                        streams.push(old);
                    }
                } else if let Some(old) = previous.take() {
                    streams.push(old);
                }
                previous = Some(agent);
            }
            streams.extend(previous);
            streams
        }
    });
    for streams in futures_util::future::join_all(runs).await {
        all.extend(streams);
    }
    let total = servers.len() * ROUNDS;
    assert_eq!(all.len(), total);
    // end whatever is still connected, then every stream's cleanup must have run
    for agent in &mut all {
        agent.disconnect();
    }
    within("every stream's cleanup", STEP, async {
        while hub.stream_cleanups() < total as u64 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(hub.connected_count().await, 0);
    assert_eq!(hub.tunnel_count().await, 0);
    for server in servers {
        assert!(hub.latest_telemetry(server).await.is_none());
    }
}

#[test]
fn the_vezha_153_test_of_suite_5_is_still_there() {
    // the reconnect defect is pinned by suite 5; this suite does not duplicate it,
    // so the reference must not rot
    let suite_5 = include_str!("http_characterization_streaming_tests.rs");
    assert!(
        suite_5.contains("async fn a_reconnecting_agent_stays_online_when_its_old_stream_ends()")
    );
    assert!(
        suite_5.contains(
            "async fn tunnel_an_oversized_agent_message_tears_the_agent_connection_down()"
        )
    );
}

// ---------------------------------------------------------------------------
// AGENTCONTROL: policy refresh, telemetry, frames, commands
// ---------------------------------------------------------------------------

fn render_server_message(world: &World, message: &grpc::ServerToAgent) -> String {
    use grpc::server_to_agent::Payload;
    match message.payload.as_ref() {
        None => "empty message".to_string(),
        Some(Payload::Welcome(w)) => format!("Welcome: {}", render_welcome(world, w)),
        Some(Payload::PolicyUpdate(p)) => {
            let expires = match &p.license_expires_at {
                None => "none".to_string(),
                Some(ts) => {
                    let at = datetime::from_unix(ts.seconds, 0).expect("a timestamp");
                    world.day_offset(datetime::test_support::day_of(at))
                }
            };
            format!(
                "PolicyUpdate ingest={} ignore=[{}] licence={} expires={expires} ip_policy={}",
                enum_name::<grpc::IngestMode>(p.ingest_mode),
                p.ignore_reasons
                    .iter()
                    .map(|r| enum_name::<grpc::IgnoreReason>(*r))
                    .collect::<Vec<_>>()
                    .join(", "),
                enum_name::<grpc::LicenseLevel>(p.effective_license),
                enum_name::<grpc::IpMismatchPolicy>(p.ip_mismatch_policy),
            )
        }
        Some(Payload::ConfigUpdate(c)) => {
            let config = c.metric_config.clone().unwrap_or_default();
            format!(
                "ConfigUpdate collectors=[{}] process_entry_limit={}",
                config
                    .active_collectors
                    .iter()
                    .map(|f| enum_name::<grpc::CollectionFeature>(*f))
                    .collect::<Vec<_>>()
                    .join(", "),
                config.process_entry_limit
            )
        }
        Some(Payload::Command(c)) => {
            let params: BTreeMap<_, _> = c.params.iter().collect();
            format!("Command type={} params={params:?}", c.command_type)
        }
        Some(Payload::SessionEvicted(e)) => format!("SessionEvicted {:?}", e.reason),
        Some(Payload::VncData(v)) => format!("VncData action={} {} bytes", v.action, v.data.len()),
        Some(Payload::TerminalData(t)) => {
            format!("TerminalData action={} {} bytes", t.action, t.data.len())
        }
    }
}

/// The paused clock, moved by `by`, and resumed at once so real I/O goes on
/// (the same pattern as suite 5): a timer of the server fires, the database and
/// the sockets are not starved.
async fn jump_clock(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn handshake_policy_refresh() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Admitted as i32);
    wait_online(&hub, server).await;
    let mut lines: Vec<String> = vec![format!(
        "at the hello: {}",
        render_welcome(&world, &welcome).replace("\n      ", " | ")
    )];

    // 25 s of stream time: the 30 s timer has not fired, nothing is sent
    jump_clock(Duration::from_secs(25)).await;
    assert!(matches!(stream.poll_now().await, Inbound::Silent));
    lines.push("after 25 s: nothing sent".to_string());

    // the database changes; the next refresh (30 s) tells the agent
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = TRUE WHERE id = '{server}';
             UPDATE clusters SET enabled_collectors_json = '[\"cpu\",\"memory\",\"bogus\"]' WHERE id = '{}';",
            world.id("c_main")
        ))
        .await;
    lines.push(
        "database: server paused, cluster collectors = cpu, memory (and an unknown name)"
            .to_string(),
    );
    jump_clock(Duration::from_secs(10)).await;
    for step in ["first", "second"] {
        let message = match stream.next(STEP).await {
            Inbound::Message(m) => m,
            other => panic!("expected a refresh message, got {other:?}"),
        };
        lines.push(format!(
            "after 35 s, {step} message: {}",
            render_server_message(&world, &message)
        ));
    }
    // VEZHA-160: the server is paused, so the hub no longer stores what the stream sends
    ingest_mode_tests::send_and_settle(&hub, &stream, server, vec![telemetry_frame(server, 5)])
        .await;
    assert!(hub.latest_telemetry(server).await.is_none());
    lines.push(format!(
        "telemetry sent after the first refresh (server paused): not stored ({} dropped by the hub)",
        hub.ingest_mode_drops()
            .get(crate::metrics::IngestDropReason::PlatformPaused)
    ));

    // the licence ends; the refresh at 60 s tells the agent again
    world
        .exec(&format!(
            "UPDATE licenses SET end_date = CURRENT_DATE - 1 WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
        ))
        .await;
    lines.push("database: the licence ended yesterday".to_string());
    jump_clock(Duration::from_secs(30)).await;
    for step in ["first", "second"] {
        let message = match stream.next(STEP).await {
            Inbound::Message(m) => m,
            other => panic!("expected a refresh message, got {other:?}"),
        };
        lines.push(format!(
            "after 65 s, {step} message: {}",
            render_server_message(&world, &message)
        ));
    }
    ingest_mode_tests::send_and_settle(&hub, &stream, server, vec![telemetry_frame(server, 6)])
        .await;
    assert!(hub.latest_telemetry(server).await.is_none());
    lines.push(format!(
        "telemetry after the licence ended (the server still paused): not stored ({} dropped by the hub under the licence reason)",
        hub.ingest_mode_drops()
            .get(crate::metrics::IngestDropReason::LicenseExpired)
    ));

    // the server is resumed and the licence runs again: the same stream is stored again, and
    // the hub injects the licence days the refresh cached into what it stores
    world
        .exec(&format!(
            "UPDATE servers SET platform_paused = FALSE WHERE id = '{server}';
             UPDATE licenses SET end_date = CURRENT_DATE + 30 WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
        ))
        .await;
    lines.push("database: the server resumed and the licence runs for 30 more days".to_string());
    jump_clock(Duration::from_secs(30)).await;
    for step in ["first", "second"] {
        let message = match stream.next(STEP).await {
            Inbound::Message(m) => m,
            other => panic!("expected a refresh message, got {other:?}"),
        };
        lines.push(format!(
            "after 95 s, {step} message: {}",
            render_server_message(&world, &message)
        ));
    }
    stream.send(telemetry_frame(server, 7)).await;
    let days = within("telemetry with the licence metric", STEP, async {
        loop {
            if let Some(t) = hub.latest_telemetry(server).await {
                if t.seq == 7 {
                    return t
                        .metrics
                        .iter()
                        .filter(|m| m.metric_key == "license.days_until_expiry")
                        .map(|m| m.value)
                        .collect::<Vec<_>>();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    lines.push(format!(
        "telemetry stored again on the same stream carries license.days_until_expiry = {days:?} (30 days left)"
    ));
    assert_eq!(days, vec![30.0]);
    // the agent was never disconnected by any of it
    lines.push(format!(
        "stream still open, agent still in the hub: {}",
        hub.is_online(server).await
    ));
    let text = format!(
        "gRPC AgentControl: the policy refresh the ingress runs every 30 s per stream\n\
         (`run_policy_loop`), driven by the paused tokio clock (no sleeping). The refresh sends\n\
         a ConfigUpdate (collectors from the cluster, `bogus` dropped) and then a PolicyUpdate,\n\
         re-reads licence and pause from the database (the geo recheck is NOT exercised here:\n\
         this ingress has no GeoIP reader), and caches the licence days that\n\
         the ingress adds to the telemetry. Since VEZHA-160 a policy that stops the agent is TOLD\n\
         and ENFORCED: the hub drops the telemetry of a stream whose mode is not Active, and\n\
         stores it again on the same stream once a refresh says Active.\n\n{}",
        lines.join("\n")
    );
    record("handshake_policy_refresh", &world.norm().text(&text));
}

/// The ingress started with a NATS client, the alert evaluator on the same NATS
/// stub writing to a metrics database, and the business world.
struct Telemetry {
    world: World,
    pipeline: crate::alert_pipeline::Pipeline,
    metrics: TestDb,
    metrics_db: tokio_postgres::Client,
    ingress: Ingress,
}

async fn telemetry_world() -> Telemetry {
    let world = World::create().await;
    let metrics = TestDb::create_empty().await.expect("a metrics database");
    crate::alert_pipeline::create_metric_tables(&metrics).await;
    let business_url = world.app.db.as_ref().unwrap().url().to_string();
    let pipeline = crate::alert_pipeline::Pipeline::start(&business_url, metrics.url()).await;
    let nats = async_nats::connect(pipeline.nats.url())
        .await
        .expect("connect to the NATS stub");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&nats)),
            redis: None,
        },
    )
    .await;
    let metrics_db = connect_postgres(metrics.url(), "grpc-telemetry-metrics")
        .await
        .expect("connect to the metrics database");
    Telemetry {
        world,
        pipeline,
        metrics,
        metrics_db,
        ingress,
    }
}

impl Telemetry {
    async fn rows_of(&self, server: Uuid) -> Vec<(String, f64)> {
        let mut rows: Vec<(String, f64)> = self
            .metrics_db
            .query(
                "SELECT metric_key, metric_value FROM metric_samples WHERE server_id = $1 ORDER BY metric_key, metric_value",
                &[&server.to_string()],
            )
            .await
            .expect("metric rows")
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        rows.sort_by(|a, b| a.partial_cmp(b).unwrap());
        rows
    }

    async fn wait_rows(&self, server: Uuid, count: usize) -> Vec<(String, f64)> {
        until_progress(
            "the metric rows to be written",
            NO_PROGRESS,
            PROGRESS_CAP,
            || async move {
                let rows = self.rows_of(server).await;
                if rows.len() >= count {
                    Observed::Done(rows)
                } else {
                    Observed::Pending(format!("{} of {count} metric rows", rows.len()))
                }
            },
        )
        .await
    }

    fn accepted(&self) -> Vec<crate::nats_stub::Published> {
        self.pipeline.nats.published_on("vezha.telemetry.accepted")
    }

    async fn wait_accepted(&self, count: usize) {
        until_progress(
            "the telemetry to reach NATS",
            NO_PROGRESS,
            PROGRESS_CAP,
            || async move {
                let seen = self.accepted().len();
                if seen >= count {
                    Observed::Done(())
                } else {
                    Observed::Pending(format!("{seen} of {count} messages on NATS"))
                }
            },
        )
        .await;
    }
}

async fn wait_sample(hub: &Hub, server: Uuid, seq: u64) -> grpc::TelemetrySample {
    until_progress(
        "the hub to hold the sample",
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let latest = hub.latest_telemetry(server).await;
            match latest {
                Some(t) if t.seq == seq => Observed::Done(t),
                Some(t) => {
                    Observed::Pending(format!("the hub holds seq {} (waiting for {seq})", t.seq))
                }
                None => {
                    Observed::Pending(format!("the hub holds no sample (waiting for seq {seq})"))
                }
            }
        },
    )
    .await
}

fn metric(key: &str, value: f64) -> grpc::MetricPoint {
    grpc::MetricPoint {
        metric_key: key.to_string(),
        labels: Default::default(),
        value,
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn telemetry_acceptance() {
    let t = telemetry_world().await;
    let world = &t.world;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let other = world.id("s_360");
    let agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "before any frame: agent in the hub {}, telemetry held {}, NATS messages {}",
        hub.is_online(server).await,
        hub.latest_telemetry(server).await.is_some(),
        t.accepted().len()
    ));

    // 1. a sample that CLAIMS another server's id in its body
    let mut sample = sample_telemetry(server);
    sample.server_id = other.to_string();
    sample.seq = 7;
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 7).await;
    t.wait_accepted(1).await;
    let published = t.accepted()[0].json();
    let rows = t.wait_rows(server, 3).await;
    lines.push(format!(
        "sample 1 (cpu.total 12.5, mem.used_pct 40, body server_id = ANOTHER server):\n  hub: held under the AUTHENTICATED id: {}; nothing under the claimed id: {}; the body keeps the claimed id: {}\n  NATS vezha.telemetry.accepted: server_id = the authenticated id: {}, keys = {:?}, metrics = {}\n  metrics database rows for the authenticated server: {:?}\n  metrics database rows for the claimed server: {}",
        held.seq == 7,
        hub.latest_telemetry(other).await.is_none(),
        held.server_id == other.to_string(),
        published["server_id"] == server.to_string(),
        published.as_object().unwrap().keys().collect::<Vec<_>>(),
        published["metrics"].as_array().unwrap().len(),
        rows,
        t.rows_of(other).await.len(),
    ));
    assert_eq!(
        rows.len(),
        3,
        "two sent metrics plus the licence metric the evaluator adds"
    );
    assert!(
        rows.iter()
            .any(|(k, v)| k == "license.days_until_expiry" && *v == 30.0)
    );
    assert!(t.rows_of(other).await.is_empty());

    // 2. out of order and replayed sequence numbers (VEZHA-172): a repeat or a lower number
    // within one stream is dropped whole, a higher one is accepted
    for seq in [3u64, 7, 3] {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("cpu.total", seq as f64)];
        agent.send_telemetry(sample).await;
    }
    let mut next = sample_telemetry(server);
    next.seq = 8;
    next.metrics = vec![metric("cpu.total", 8.0)];
    agent.send_telemetry(next).await;
    t.wait_accepted(2).await;
    let after = wait_sample(&hub, server, 8).await;
    let stats = hub.telemetry_ingest_stats();
    lines.push(format!(
        "sequence numbers 3, 7, 3 after 7: dropped, none reaches NATS or the hub ({} NATS messages for them; counted: {} duplicate, {} replayed); 8 after them is accepted (the hub holds seq {}, {} NATS messages in all)",
        t.accepted().len() - 2,
        stats.duplicate,
        stats.replayed,
        after.seq,
        t.accepted().len()
    ));
    assert_eq!((stats.duplicate, stats.replayed), (1, 2));

    // 3. an agent-supplied licence metric is dropped before the hub, NATS and the database
    let mut sample = sample_telemetry(server);
    sample.seq = 20;
    sample.metrics = vec![metric("license.days_until_expiry", 9999.0)];
    agent.send_telemetry(sample).await;
    // a marker sample proves the evaluator got past the forged one (it handles messages in order)
    let mut marker = sample_telemetry(server);
    marker.seq = 21;
    marker.metrics = vec![metric("marker.license", 1.0)];
    agent.send_telemetry(marker).await;
    let rows = within("the licence marker row", STEP, async {
        loop {
            let rows = t.rows_of(server).await;
            if rows.iter().any(|(k, _)| k == "marker.license") {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let mut licence_values: Vec<f64> = rows
        .iter()
        .filter(|(k, _)| k == "license.days_until_expiry")
        .map(|(_, v)| *v)
        .collect();
    licence_values.dedup();
    lines.push(format!(
        "an agent that sends metric license.days_until_expiry = 9999: dropped before the hub, NATS and the database (reserved metrics counted: {}); the values stored under that key are the evaluator's own: {:?}",
        hub.telemetry_ingest_stats().reserved,
        licence_values
    ));
    assert_eq!(licence_values, [30.0]);

    // 4. a NaN value: dropped alone, the valid metric of the sample is kept
    let mut sample = sample_telemetry(server);
    sample.seq = 30;
    sample.metrics = vec![metric("nan.first", 1.0), metric("nan.second", f64::NAN)];
    agent.send_telemetry(sample).await;
    let held = wait_sample(&hub, server, 30).await;
    t.wait_accepted(5).await;
    let nan_json = t.accepted().last().unwrap().text();
    // a marker sample proves the evaluator got past the NaN message
    let mut marker = sample_telemetry(server);
    marker.seq = 31;
    marker.metrics = vec![metric("marker", 1.0)];
    agent.send_telemetry(marker).await;
    within("the marker row", STEP, async {
        loop {
            if t.rows_of(server).await.iter().any(|(k, _)| k == "marker") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let nan_rows: Vec<String> = t
        .rows_of(server)
        .await
        .iter()
        .filter(|(k, _)| k.starts_with("nan."))
        .map(|(k, _)| k.clone())
        .collect();
    lines.push(format!(
        "a sample whose second metric is NaN: the value is dropped, the hub holds the sample with {} metric, NATS carries no `value: null` ({}), the evaluator writes the valid first metric (rows written for it: {nan_rows:?}; the NaN is counted: {})",
        held.metrics.len(),
        !nan_json.contains("\"value\":null"),
        hub.telemetry_ingest_stats().non_finite,
    ));
    assert_eq!(nan_rows, ["nan.first"]);

    // 5. rate (VEZHA-172): 300 samples back to back on a NEW stream (a full bucket), the burst
    // is let through and the rest dropped, never the stream
    let burst_agent = FakeAgent::connect(&t.ingress, server, AgentScript::Obliging).await;
    let published_before = t.accepted().len();
    let dropped_before = hub.telemetry_ingest_stats().rate_limited;
    let started = std::time::Instant::now();
    for seq in 1000..1300u64 {
        let mut sample = sample_telemetry(server);
        sample.seq = seq;
        sample.metrics = vec![metric("rate.test", seq as f64)];
        burst_agent.send_telemetry(sample).await;
    }
    let settled =
        telemetry_ingest_tests::accepted_when_settled(&t, Duration::from_millis(400)).await;
    let elapsed = started.elapsed();
    let admitted = settled - published_before;
    let rate_limited = (hub.telemetry_ingest_stats().rate_limited - dropped_before) as usize;
    // The 300 - n rows are written one by one by the evaluator, so the time they take is the
    // speed of the host (VEZHA-228). The bound is on PROGRESS (`until_progress`, the shared
    // helper of the train 2 fix slice, which this loop was the first form of): the wait ends
    // when the count has not moved for `NO_PROGRESS`, and `PROGRESS_CAP` stops a count that
    // crawls for ever.
    let rows_source = &t;
    let rate_rows = until_progress("every rate row", NO_PROGRESS, PROGRESS_CAP, || async move {
        let n = rows_source
            .rows_of(server)
            .await
            .iter()
            .filter(|(k, _)| k == "rate.test")
            .count();
        if n >= admitted {
            Observed::Done(n)
        } else {
            Observed::Pending(format!("{n} of {admitted} rate rows written"))
        }
    })
    .await;
    let most = 30 + (elapsed.as_secs_f64() * 5.0).ceil() as usize + 1;
    lines.push(format!(
        "300 samples sent back to back: the burst of 30 plus at most the 5 a second the test took reach NATS (admitted count within 30 ..= 30 + 5 * seconds the test took: {}); the others are dropped and counted ({}); every admitted sample's rate row is written ({}); the stream is still open: {}",
        (30..=most).contains(&admitted),
        admitted + rate_limited == 300,
        rate_rows == admitted,
        hub.is_online(server).await,
    ));
    assert!(
        (30..=most).contains(&admitted),
        "{admitted} of 300 in {elapsed:?}"
    );
    assert_eq!(admitted + rate_limited, 300);

    // 6. VEZHA-160: a server told to IGNORE telemetry has it dropped by the hub (a heartbeat sent
    // after the sample is counted once the sample has been handled)
    let paused = world.id("s_paused");
    let ignored = FakeAgent::connect(&t.ingress, paused, AgentScript::Obliging).await;
    assert_eq!(ignored.welcome.ingest_mode, grpc::IngestMode::Ignore as i32);
    let published_before = t.accepted().len();
    let heartbeats_before = hub.agent_frame_stats().heartbeats;
    let mut sample = sample_telemetry(paused);
    sample.seq = 77;
    sample.metrics = vec![metric("ignored.cpu", 5.0)];
    ignored.send_telemetry(sample).await;
    ignored
        .send_payload(
            ingest_mode_tests::heartbeat_frame(paused, 1)
                .payload
                .unwrap(),
        )
        .await;
    ingest_mode_tests::wait_heartbeats(&hub, heartbeats_before).await;
    assert!(hub.latest_telemetry(paused).await.is_none());
    assert_eq!(t.accepted().len(), published_before);
    assert!(t.rows_of(paused).await.is_empty());
    lines.push(format!(
        "a platform-paused server (Welcome says ingest=Ignore) that sends telemetry anyway: dropped by the hub ({} counted under the pause), not held, not published ({} NATS message(s) for it), {} metric rows written (the hub enforces the mode it tells, VEZHA-160)",
        hub.ingest_mode_drops()
            .get(crate::metrics::IngestDropReason::PlatformPaused),
        t.accepted().len() - published_before,
        t.rows_of(paused).await.len()
    ));

    // 7. what travels where: services, containers, web stats stay in the hub
    let held = hub
        .latest_telemetry(server)
        .await
        .expect("the hub holds the last admitted sample");
    lines.push(format!(
        "what NATS carries of a sample: server_id, session_id, seq and the metrics only; the hub's copy also holds the {} services, {} container and {} web-stats entry of the sample",
        held.services.len(),
        held.containers.len(),
        held.web_stats.len(),
    ));
    let text = format!(
        "gRPC AgentControl: what happens to a telemetry sample after the Hello. Path: stream ->\n\
         hub (latest sample per server) -> NATS `vezha.telemetry.accepted` -> the real alert\n\
         evaluator (`alert_eval::run`, on the NATS stub) -> `metric_samples` in a plain-Postgres\n\
         stand-in for the metrics database (no TimescaleDB). Redis is not wired (see\n\
         UNCOVERED_BEHAVIOURS). Since VEZHA-172 the ingress validates every sample before the hub\n\
         sees it (`telemetry_ingest`): at most 5 samples a second per stream with a burst of 30,\n\
         strictly increasing sequence numbers within a stream, no non-finite value, no\n\
         `license.*` metric from an agent. A frame or value that fails is dropped and counted;\n\
         the stream stays open.\n\n{}",
        lines.join("\n\n")
    );
    record("telemetry_acceptance", &world.norm().text(&text));
    let _keep = (&agent, &burst_agent, &ignored, &t.metrics);
}

/// The counters of the frame kinds that moved between two readings, as `name +n, name +n`
/// (VEZHA-173); empty when none did.
fn frame_counts_since(
    before: &crate::grpc_modes::AgentFrameStats,
    after: &crate::grpc_modes::AgentFrameStats,
) -> String {
    [
        ("heartbeats", before.heartbeats, after.heartbeats),
        (
            "user_session_events",
            before.user_session_events,
            after.user_session_events,
        ),
        (
            "removable_storage_events",
            before.removable_storage_events,
            after.removable_storage_events,
        ),
        ("empty_frames", before.empty_frames, after.empty_frames),
        (
            "repeated_hellos",
            before.repeated_hellos,
            after.repeated_hellos,
        ),
        (
            "unmatched_command_results",
            before.unmatched_command_results,
            after.unmatched_command_results,
        ),
        (
            "unrouted_tunnel_frames",
            before.unrouted_tunnel_frames,
            after.unrouted_tunnel_frames,
        ),
    ]
    .iter()
    .filter(|(_, b, a)| a != b)
    .map(|(name, b, a)| format!("{name} +{}", a - b))
    .collect::<Vec<_>>()
    .join(", ")
}

/// A raw stream, hello sent, welcome read, registered in the hub.
async fn raw_agent(world: &World, ingress: &Ingress, server: &str) -> OpenStream {
    let id = world.id(server);
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(id))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(
        welcome.admission,
        grpc::AdmissionStatus::Admitted as i32,
        "{welcome:?}"
    );
    wait_online(&world.app.state.agent_hub, id).await;
    stream
}

fn telemetry_frame(server: Uuid, seq: u64) -> grpc::AgentToServer {
    let mut sample = sample_telemetry(server);
    sample.seq = seq;
    grpc::AgentToServer {
        payload: Some(grpc::agent_to_server::Payload::Telemetry(sample)),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn frames_matrix() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut stream = raw_agent(&world, &ingress, "s_total").await;
    let mut rows: Vec<String> = Vec::new();
    use grpc::agent_to_server::Payload;

    // each frame is followed by a marker telemetry sample; once the marker is in the
    // hub the frame before it has been read, so its effect (or none) is complete
    let mut seq = 100u64;
    let mut frames: Vec<(&str, Vec<u8>)> = Vec::new();
    let msg =
        |payload: Option<Payload>| prost::Message::encode_to_vec(&grpc::AgentToServer { payload });
    frames.push((
        "telemetry sample (the control)",
        msg(Some(Payload::Telemetry({
            let mut s = sample_telemetry(server);
            s.seq = 50;
            s
        }))),
    ));
    frames.push((
        "command result for a command id nobody sent",
        msg(Some(Payload::CommandResult(grpc::CommandResult {
            command_id: Uuid::new_v4().to_string(),
            success: true,
            output: "x".to_string(),
            ..Default::default()
        }))),
    ));
    frames.push((
        "HeartbeatEvent",
        msg(Some(Payload::Heartbeat(grpc::HeartbeatEvent {
            server_id: server.to_string(),
            seq: 1,
            ..Default::default()
        }))),
    ));
    frames.push((
        "UserSessionEvent",
        msg(Some(Payload::UserSessionEvent(Default::default()))),
    ));
    frames.push((
        "RemovableStorageEvent",
        msg(Some(Payload::RemovableStorageEvent(Default::default()))),
    ));
    frames.push(("an AgentToServer with no payload", msg(None)));
    frames.push((
        "a second Hello for ANOTHER server",
        msg(Some(Payload::Hello(default_hello(world.id("s_360"))))),
    ));
    frames.push((
        "terminal data for a session nobody opened",
        msg(Some(Payload::TerminalData(grpc::TerminalData {
            session_id: "nobody".to_string(),
            data: b"x".to_vec(),
            action: 1,
            ..Default::default()
        }))),
    ));
    frames.push((
        "VNC data for a session nobody opened",
        msg(Some(Payload::VncData(grpc::VncData {
            session_id: "nobody".to_string(),
            data: b"x".to_vec(),
            action: 1,
        }))),
    ));
    frames.push((
        "a valid telemetry sample followed by an UNKNOWN protobuf field (tag 99)",
        {
            let mut bytes = prost::Message::encode_to_vec(&grpc::AgentToServer {
                payload: Some(Payload::Telemetry({
                    let mut s = sample_telemetry(server);
                    // above every marker below (100 + one per frame): sequence numbers of a
                    // stream must increase (VEZHA-172)
                    s.seq = 501;
                    s
                })),
            });
            bytes.extend_from_slice(&[0x98, 0x06, 0x01]); // field 99, varint 1
            bytes
        },
    ));
    frames.push((
        "a 1.5 MB telemetry sample with 50 000 metrics (under the 4 MiB limit)",
        msg(Some(Payload::Telemetry({
            let mut s = sample_telemetry(server);
            s.seq = 502;
            s.metrics = (0..50_000)
                .map(|i| metric(&format!("bulk.metric.{i}"), i as f64))
                .collect();
            s
        }))),
    ));
    for (label, bytes) in frames {
        let carries_telemetry = match <grpc::AgentToServer as prost::Message>::decode(&bytes[..]) {
            Ok(grpc::AgentToServer {
                payload: Some(Payload::Telemetry(t)),
            }) => Some(t),
            _ => None,
        };
        let counts_before = hub.agent_frame_stats();
        stream.send_raw(bytes).await;
        let effect = if let Some(t) = carries_telemetry {
            // a telemetry frame: it must show up in the hub as the sample it is
            let held = wait_sample(&hub, server, t.seq).await;
            format!(
                "read as telemetry: the hub holds it ({} metrics)",
                held.metrics.len()
            )
        } else {
            seq += 1;
            stream.send(telemetry_frame(server, seq)).await;
            wait_sample(&hub, server, seq).await;
            // VEZHA-173: no frame is dropped without a counter; the row says which one moved
            let counted = frame_counts_since(&counts_before, &hub.agent_frame_stats());
            assert!(
                !counted.is_empty(),
                "{label}: read and dropped with no counter moving"
            );
            format!(
                "read and counted ({counted}): the next message (a marker telemetry sample) is processed, no other effect"
            )
        };
        rows.push(format!(
            "{label}\n  -> {effect}; stream open and agent registered: {}",
            hub.is_online(server).await
        ));
    }

    // fatal ones, each on a fresh agent of its own
    stream.close_send();
    wait_offline(&hub, server).await;
    let fatal: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "bytes that are not protobuf in the middle of a stream",
            "s_360",
            vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        ),
        ("a truncated message in the middle of a stream", "s_720", {
            let mut bytes = msg(Some(Payload::Telemetry(sample_telemetry(
                world.id("s_720"),
            ))));
            bytes.truncate(bytes.len() / 2);
            bytes
        }),
    ];
    for (label, name, bytes) in fatal {
        let mut stream = raw_agent(&world, &ingress, name).await;
        stream.send_raw(bytes).await;
        // VEZHA-173: the stream ends with a status that says (in a fixed text) that a message
        // could not be read; nothing of the decoder or of the bytes is in it
        let ended = loop {
            match stream.next(STEP).await {
                Inbound::Message(_) => continue,
                Inbound::Closed => break "the server ends the stream normally".to_string(),
                Inbound::Failed(status) => {
                    break format!(
                        "the stream fails with {:?} {:?}",
                        status.code(),
                        status.message()
                    );
                }
                other => break format!("{other:?}"),
            }
        };
        wait_offline(&hub, world.id(name)).await;
        rows.push(format!(
            "{label}\n  -> {ended}; the agent is deregistered from the hub"
        ));
    }
    let text = format!(
        "gRPC AgentControl/AgentStream: frames the agent sends after the Hello. Each non-fatal\n\
         frame is followed by a marker telemetry sample: the marker's arrival in the hub proves the\n\
         frame before it was read and the stream kept going. Messages over 4 MiB: suite 5\n\
         (`tunnel_an_oversized_agent_message_tears_the_agent_connection_down`). Since VEZHA-173 no\n\
         frame is dropped without a counter (the counter that moved is in the row): heartbeat, user\n\
         session and removable storage events are read and COUNTED, none is stored (the product has\n\
         no table or view for them); a heartbeat also refreshes `servers.last_seen_at` (bounded:\n\
         `agent_frames_tests`). A message that cannot be read ends the stream with a fixed status.\n\n{}",
        rows.join("\n\n")
    );
    record("frames_matrix", &world.norm().text(&text));
}

async fn answer_hub_command(
    hub: &Hub,
    server: Uuid,
    command_type: i32,
    params: std::collections::HashMap<String, String>,
) -> Result<grpc::CommandResult, String> {
    within(
        "a command round trip",
        STEP,
        hub.send_command(server, command_type, params),
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn command_round_trip() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let mut lines: Vec<String> = Vec::new();

    // success, an agent error, JSON output: three agents, three servers
    let ok = FakeAgent::connect(&ingress, world.id("s_total"), AgentScript::Obliging).await;
    let _failing = FakeAgent::connect(&ingress, world.id("s_360"), AgentScript::Failing).await;
    wait_online(&hub, world.id("s_total")).await;
    wait_online(&hub, world.id("s_360")).await;
    let result = answer_hub_command(
        &hub,
        world.id("s_total"),
        10,
        [("service_name".to_string(), "nginx".to_string())].into(),
    )
    .await
    .expect("a result");
    let seen = ok.received();
    let Received::Command {
        command_id,
        command_type,
        params,
    } = &seen[0]
    else {
        panic!("{seen:?}")
    };
    lines.push(format!(
        "success: success={} output={:?} error={:?} exit_code={}\n  the agent saw: command_type={command_type}, params={params:?}, command_id is a UUID: {}",
        result.success, result.output, result.error, result.exit_code,
        Uuid::parse_str(command_id).is_ok(),
    ));
    let result = answer_hub_command(&hub, world.id("s_360"), 11, Default::default())
        .await
        .expect("a result");
    lines.push(format!(
        "agent error: success={} output={:?} error={:?} (a failed command is an Ok result of the hub, not an Err)",
        result.success, result.output, result.error
    ));

    // what travels in a command unchanged
    let mut params: std::collections::HashMap<String, String> = (0..100)
        .map(|i| (format!("k{i}"), format!("v{i}")))
        .collect();
    params.insert(String::new(), String::new());
    params.insert(
        "unicode".to_string(),
        "\u{1F600} \u{0000} \n \"quoted\" ; rm -rf /".to_string(),
    );
    params.insert("big".to_string(), "b".repeat(1024 * 1024));
    let mark = ok.mark();
    answer_hub_command(&hub, world.id("s_total"), 1, params.clone())
        .await
        .expect("a result");
    let got = ok.received_since(mark);
    let Received::Command {
        params: seen_params,
        ..
    } = &got[0]
    else {
        panic!("{got:?}")
    };
    let same: bool = seen_params.len() == params.len()
        && params.iter().all(|(k, v)| seen_params.get(k) == Some(v));
    lines.push(format!(
        "104 params including an empty key, control characters and a 1 MiB value reach the agent unchanged: {same}"
    ));
    assert!(same);
    for ty in [0, -1, 9999, i32::MAX] {
        let result = answer_hub_command(&hub, world.id("s_total"), ty, Default::default())
            .await
            .expect("a result");
        assert!(result.success);
    }
    lines.push("command types 0, -1, 9999 and i32::MAX are relayed as they are (the hub validates nothing; the proto knows 0..=34)".to_string());

    // ids are unique, and 20 commands at once each get their own answer
    let mut handles = Vec::new();
    for ty in 100..120 {
        let hub = hub.clone();
        let server = world.id("s_total");
        handles.push(tokio::spawn(async move {
            hub.send_command(server, ty, Default::default()).await
        }));
    }
    let mut answers = Vec::new();
    for h in handles {
        answers.push(
            within("a concurrent command", STEP, h)
                .await
                .unwrap()
                .unwrap()
                .output,
        );
    }
    answers.sort();
    let expected: Vec<String> = {
        let mut e: Vec<String> = (100..120)
            .map(|n| format!("agent output for command {n}"))
            .collect();
        e.sort();
        e
    };
    assert_eq!(answers, expected);
    let ids: std::collections::HashSet<String> = ok
        .received()
        .iter()
        .filter_map(|r| match r {
            Received::Command { command_id, .. } => Some(command_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids.len(),
        ok.received().len(),
        "every command id is different"
    );
    lines.push(
        "20 concurrent commands: each gets its own answer, every command id is unique".to_string(),
    );

    // no agent at all
    let offline = answer_hub_command(&hub, world.id("s_720"), 10, Default::default()).await;
    let fire_offline = hub
        .fire_command(world.id("s_720"), 10, Default::default())
        .await;
    lines.push(format!(
        "server with no agent: send_command = {offline:?}, fire_command = {fire_offline:?}"
    ));
    let fired = hub
        .fire_command(world.id("s_total"), 77, Default::default())
        .await;
    lines.push(format!(
        "fire_command to a connected agent: {fired:?} (no answer is awaited)"
    ));

    // a silent agent: the 30 s timeout, on the paused clock
    let silent = FakeAgent::connect(&ingress, world.id("s_720"), AgentScript::Silent).await;
    wait_online(&hub, world.id("s_720")).await;
    let silent_id = world.id("s_720");
    let mark = silent.mark();
    let call = hub.send_command(silent_id, 1, Default::default());
    tokio::pin!(call);
    tokio::select! {
        r = &mut call => panic!("answered before the agent got the command: {r:?}"),
        _ = silent.wait_for("the command at the silent agent", mark, STEP, |r| matches!(r, Received::Command { .. }).then_some(())) => {}
    }
    let first_id = match silent
        .received_since(mark)
        .iter()
        .find(|r| matches!(r, Received::Command { .. }))
        .expect("the command reached the silent agent")
    {
        Received::Command { command_id, .. } => command_id.clone(),
        other => panic!("{other:?}"),
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        futures_util::poll!(&mut call).is_pending(),
        "no timeout at 29 s"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    let mut timed_out = None;
    for _ in 0..50 {
        if let std::task::Poll::Ready(r) = futures_util::poll!(&mut call) {
            timed_out = Some(r);
            break;
        }
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let timed_out = timed_out.expect("the command had not timed out at 31 s");
    lines.push(format!(
        "silent agent: pending at 29 s, at 31 s: {timed_out:?} (the timeout is the hub's 30 s)"
    ));
    assert_eq!(timed_out.unwrap_err(), "Command timed out");

    // a late result after the timeout is dropped, the stream goes on
    silent
        .send_payload(grpc::agent_to_server::Payload::CommandResult(
            grpc::CommandResult {
                command_id: first_id.clone(),
                success: true,
                output: "too late".to_string(),
                ..Default::default()
            },
        ))
        .await;
    silent.send_telemetry(sample_telemetry(silent_id)).await;
    wait_sample(&hub, silent_id, 7).await;
    lines.push(
        "a result that arrives after the timeout: dropped silently, the stream keeps going"
            .to_string(),
    );

    // results the hub must not accept
    let second = hub.send_command(silent_id, 2, Default::default());
    tokio::pin!(second);
    let mark = silent.mark();
    tokio::select! {
        r = &mut second => panic!("answered early: {r:?}"),
        _ = silent.wait_for("the second command", mark, STEP, |r| matches!(r, Received::Command { command_type: 2, .. }).then_some(())) => {}
    }
    let second_id = match silent
        .received_since(mark)
        .iter()
        .find(|r| matches!(r, Received::Command { .. }))
        .expect("the command reached the silent agent")
    {
        Received::Command { command_id, .. } => command_id.clone(),
        other => panic!("{other:?}"),
    };
    // (a) another agent (s_total) answers with this command id
    ok.send_payload(grpc::agent_to_server::Payload::CommandResult(
        grpc::CommandResult {
            command_id: second_id.clone(),
            success: true,
            output: "forged by another agent".to_string(),
            ..Default::default()
        },
    ))
    .await;
    let mut marker = sample_telemetry(world.id("s_total"));
    marker.seq = 4242;
    ok.send_telemetry(marker).await;
    wait_sample(&hub, world.id("s_total"), 4242).await;
    assert!(
        futures_util::poll!(&mut second).is_pending(),
        "another agent's result must not resolve the command"
    );
    lines.push("a result for this command id from ANOTHER agent: dropped (the waiter is scoped to the server it was sent to)".to_string());
    // (b) an unknown id from the right agent
    silent
        .send_payload(grpc::agent_to_server::Payload::CommandResult(
            grpc::CommandResult {
                command_id: Uuid::new_v4().to_string(),
                success: true,
                output: "unknown id".to_string(),
                ..Default::default()
            },
        ))
        .await;
    // (c) the real one, twice, with an exit code and a 2 MiB output
    for (output, exit_code) in [
        ("2".repeat(2 * 1024 * 1024), 7),
        ("duplicate".to_string(), 0),
    ] {
        silent
            .send_payload(grpc::agent_to_server::Payload::CommandResult(
                grpc::CommandResult {
                    command_id: second_id.clone(),
                    success: exit_code == 0,
                    output,
                    error: "boom".to_string(),
                    exit_code,
                },
            ))
            .await;
    }
    let result = within("the real result", STEP, &mut second)
        .await
        .expect("the real result");
    lines.push(format!(
        "the right agent's result: success={} exit_code={} output of {} bytes, error={:?}; the first of two results with one id wins, an unknown id was ignored",
        result.success, result.exit_code, result.output.len(), result.error
    ));
    assert_eq!(result.exit_code, 7);
    assert_eq!(result.output.len(), 2 * 1024 * 1024);
    let text = format!(
        "gRPC AgentControl: the command round trip hub -> agent -> hub over the real stream.\n\
         The timeout is moved with the paused tokio clock, nothing sleeps.\n\n{}",
        lines.join("\n\n")
    );
    record("command_round_trip", &world.norm().text(&text));
}

// ---------------------------------------------------------------------------
// AGENTCONTROL: tunnel data, the NATS relay, transport, idle behaviour
// ---------------------------------------------------------------------------

async fn recv_exact(rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>, what: &str) -> Vec<u8> {
    within(what, STEP, rx.recv())
        .await
        .expect("the tunnel channel is open")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_data() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let (a, b) = (world.id("s_total"), world.id("s_360"));
    let agent_a = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    let agent_b = FakeAgent::connect(&ingress, b, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    wait_online(&hub, b).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
    let guard = hub
        .register_tunnel_guarded(a, "sess-a".to_string(), tx)
        .await;
    let mut lines: Vec<String> = Vec::new();

    // bytes unchanged: every value, nothing, 3 MiB
    let all: Vec<u8> = (0..=255u8).collect();
    agent_a.send_terminal("sess-a", &all, 1).await;
    assert_eq!(recv_exact(&mut rx, "all byte values").await, all);
    agent_a.send_terminal("sess-a", &[], 1).await;
    assert!(recv_exact(&mut rx, "an empty frame").await.is_empty());
    let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    agent_a.send_vnc("sess-a", &big, 1).await;
    assert_eq!(recv_exact(&mut rx, "3 MiB").await, big);
    lines.push("agent -> hub: every byte value, an empty frame and a 3 MiB frame arrive unchanged; a VncData frame reaches a session registered as a terminal (the kind is not checked, only the session id)".to_string());

    // order
    for i in 0..500u32 {
        agent_a.send_terminal("sess-a", &i.to_be_bytes(), 1).await;
    }
    let mut ordered = true;
    for i in 0..500u32 {
        ordered &= recv_exact(&mut rx, "an ordered frame").await == i.to_be_bytes();
    }
    assert!(ordered);
    lines.push("500 frames in a burst arrive in order".to_string());

    // the action field is not looked at on the way in
    agent_a.send_terminal("sess-a", b"x", 99).await;
    assert_eq!(recv_exact(&mut rx, "an odd action").await, b"x");
    lines.push("agent -> hub: the action field (1 data, 2 resize, 3 started, or 99) is dropped on the way in: only the bytes are delivered (4, an exited terminal, ends the session: VEZHA-147, grpc_modes/tunnel_end_tests.rs)".to_string());

    // scoping: another agent, an unknown session, a closed session
    agent_b
        .send_terminal("sess-a", b"from the wrong agent", 1)
        .await;
    agent_b.send_telemetry(sample_telemetry(b)).await;
    wait_sample(&hub, b, 7).await;
    agent_a.send_terminal("nobody", b"unknown session", 1).await;
    agent_a.send_terminal("sess-a", b"marker", 1).await;
    assert_eq!(recv_exact(&mut rx, "the marker").await, b"marker");
    assert!(rx.try_recv().is_err(), "nothing but the marker arrived");
    lines.push("a frame for the session from ANOTHER agent, and one for an unknown session: dropped (the next frame delivered is the marker)".to_string());
    drop(guard);
    agent_a.send_terminal("sess-a", b"after the guard", 1).await;
    agent_a
        .send_telemetry({
            let mut t = sample_telemetry(a);
            t.seq = 8;
            t
        })
        .await;
    wait_sample(&hub, a, 8).await;
    assert!(rx.try_recv().is_err());
    lines.push("a frame for a session after its guard was dropped: dropped".to_string());

    // hub -> agent
    for action in [1, 2, 99] {
        hub.send_terminal_data(a, "s", vec![action as u8; 3], action)
            .await
            .expect("send");
        hub.send_vnc_data(a, "v", vec![action as u8; 2], action)
            .await
            .expect("send");
    }
    let received = within("all six frames", STEP, async {
        loop {
            let r: Vec<Received> = agent_a
                .received()
                .into_iter()
                .filter(|r| matches!(r, Received::TerminalData { .. } | Received::VncData { .. }))
                .collect();
            if r.len() >= 6 {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    lines.push(format!(
        "hub -> agent: terminal and VNC frames with actions 1, 2 and 99 arrive with their action and bytes ({} frames, actions {:?}); the hub does not restrict the action",
        received.len(),
        received
            .iter()
            .map(|r| match r {
                Received::TerminalData { action, .. } | Received::VncData { action, .. } => *action,
                _ => -1,
            })
            .collect::<Vec<_>>()
    ));
    let offline = hub
        .send_terminal_data(world.id("s_720"), "s", vec![1], 1)
        .await;
    lines.push(format!("hub -> a server with no agent: {offline:?}"));
    let text = format!(
        "gRPC AgentControl: tunnel (terminal / VNC) bytes through the stream, at the hub\n\
         (`register_tunnel_guarded`, `deliver_tunnel_data`, `send_terminal_data`, `send_vnc_data`).\n\
         The browser side (WebSockets, audit, close semantics) is suite 5.\n\n{}",
        lines.join("\n\n")
    );
    record("tunnel_data", &world.norm().text(&text));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_stalled_tunnel_consumer_freezes_only_its_own_agent() {
    // A consumer that stops reading (a browser that stalls, with its channel full) stops
    // its agent's whole inbound loop (telemetry, command results): the frame that waits
    // for room is awaited by that agent's stream task. `deliver_tunnel_data` used to wait
    // while holding the READ lock of the tunnel registry, and a tokio RwLock that has a
    // waiting writer queues every later reader, so registering ANY tunnel (a write), the
    // sweep at the end of ANY stream (VEZHA-199) and every other agent's tunnel data
    // waited with it. It now clones the sender and lets go of the lock before it waits
    // (VEZHA-199 QA): only the stalled consumer's own agent is held.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    // (VEZHA-241 QA) this test is about a stall that lasts until the consumer reads: the default
    // bound of 5 s would cut the tunnel off on a machine that is starved for that long
    hub.set_tunnel_send_timeout(Duration::from_secs(3600));
    let (a, b) = (world.id("s_total"), world.id("s_360"));
    let agent_a = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    let agent_b = FakeAgent::connect(&ingress, b, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    wait_online(&hub, b).await;
    // capacity 1 stands for "the consumer's channel is full" (production: 2048)
    let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let _guard_a = hub.register_tunnel_guarded(a, "sa".to_string(), tx_a).await;
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let _guard_b = hub.register_tunnel_guarded(b, "sb".to_string(), tx_b).await;

    for n in 0..3u8 {
        agent_a.send_terminal("sa", &[n], 1).await;
    }
    agent_a
        .send_telemetry({
            let mut t = sample_telemetry(a);
            t.seq = 901;
            t
        })
        .await;
    // let the second frame reach the full channel (absence, bounded in real time)
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !hub.latest_telemetry(a).await.is_some_and(|t| t.seq == 901),
        "the stalled tunnel's own agent made progress"
    );
    // its COMMAND RESULT waits behind the stalled send too (VEZHA-241): the command reaches the
    // agent (the hub's outbound channel is not the stalled one), the answer is queued behind
    let command = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.send_command(a, 10, std::collections::HashMap::new())
                .await
        })
    };
    // the other agent's world: a new tunnel registration, and its own tunnel data + telemetry
    let registering = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
            let guard = hub.register_tunnel_guarded(b, "sb2".to_string(), tx).await;
            drop(guard);
        })
    };
    // another agent's TELEMETRY alone is not affected: it does not touch the tunnel registry
    agent_b
        .send_telemetry({
            let mut t = sample_telemetry(b);
            t.seq = 903;
            t
        })
        .await;
    wait_sample(&hub, b, 903).await;
    // nor is a TUNNEL frame of that agent, nor the telemetry that follows it, nor a new
    // tunnel registration: none of them waits for the stalled consumer of another agent
    agent_b.send_terminal("sb", b"for b", 1).await;
    agent_b
        .send_telemetry({
            let mut t = sample_telemetry(b);
            // above 903: a lower number within a stream is a replay and is dropped (VEZHA-172)
            t.seq = 904;
            t
        })
        .await;
    within("the registration", STEP, registering)
        .await
        .expect("registered while another agent's consumer is stalled");
    assert_eq!(recv_exact(&mut rx_b, "b's frame").await, b"for b");
    wait_sample(&hub, b, 904).await;
    // while the stalled consumer's own agent is still held (absence, bounded in real time)
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !hub.latest_telemetry(a).await.is_some_and(|t| t.seq == 901),
        "the stalled tunnel's own agent made progress"
    );
    assert!(
        !command.is_finished(),
        "the stalled tunnel's own agent answered a command"
    );
    // the consumer drains: its agent's queued frames and telemetry complete (the cause)
    for _ in 0..3 {
        recv_exact(&mut rx_a, "a stalled frame").await;
    }
    wait_sample(&hub, a, 901).await;
    let answer = within("the command result", STEP, command)
        .await
        .expect("the command task")
        .expect("the agent answers");
    assert!(answer.success);
    // (the stall above is far shorter than the bound of VEZHA-241, 5 s: nothing was cut off)
    assert_eq!(hub.tunnel_count().await, 2);
    assert_eq!(hub.tunnel_relay_stats().stalled_closed, 0);
}

/// What `FakeAgent` of this server was sent as the stop of `session` (a command of `stop_cmd`).
fn stop_of(session: &'static str, stop_cmd: i32) -> impl Fn(&Received) -> Option<()> {
    move |r| match r {
        Received::Command {
            command_type,
            params,
            ..
        } if *command_type == stop_cmd
            && params.get("session_id").map(String::as_str) == Some(session) =>
        {
            Some(())
        }
        _ => None,
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_tunnel_consumer_stalled_past_the_bound_is_closed_and_its_agent_carries_on() {
    // VEZHA-241: the frame that waits for room in a full tunnel channel is awaited by the stream
    // task of the agent, so a browser that never reads again froze that agent's telemetry,
    // command results and the end of its stream for as long as it stayed stalled. The wait is
    // bounded now: at the bound THAT tunnel is closed (its entry goes, its flag is set, its
    // channel reads closed after the bytes already queued, the agent is told to stop the
    // session) and the stream goes on. The agent's other tunnel is not touched.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_tunnel_send_timeout(Duration::from_millis(2000));
    let a = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    // capacity 1 stands for "the consumer's channel is full" (production: 2048)
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let stalled = hub
        .register_tunnel_with_stop(a, "sa".to_string(), tx, Some(9))
        .await;
    // a second tunnel of the same agent whose browser reads
    let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let reading = hub
        .register_tunnel_with_stop(a, "sa2".to_string(), tx2, Some(9))
        .await;
    let mark = agent.mark();
    for n in 0..3u8 {
        agent.send_terminal("sa", &[n], 1).await;
    }
    agent
        .send_telemetry({
            let mut t = sample_telemetry(a);
            t.seq = 901;
            t
        })
        .await;
    let command = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.send_command(a, 10, std::collections::HashMap::new())
                .await
        })
    };
    // inside the bound the agent is held and the tunnel is open (absence, bounded in real time)
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !hub.latest_telemetry(a).await.is_some_and(|t| t.seq == 901),
        "the agent went on before the bound"
    );
    assert!(!stalled.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 2);

    // at the bound: the telemetry and the command result get through, the tunnel is closed
    wait_sample(&hub, a, 901).await;
    let answer = within("the command result", STEP, command)
        .await
        .expect("the command task")
        .expect("the agent answers");
    assert!(answer.success);
    assert!(
        stalled.agent_stream_ended(),
        "the flag of the closed tunnel"
    );
    assert_eq!(hub.tunnel_count().await, 1, "only the stalled tunnel went");
    // what was queued is read, then the channel reads closed: the frame that found no room was
    // dropped with the tunnel, the one after it found no entry
    assert_eq!(recv_exact(&mut rx, "the queued frame").await, vec![0]);
    assert_eq!(
        within("the closed channel", STEP, rx.recv()).await,
        None,
        "the stalled tunnel's channel did not close"
    );
    // the agent was told to stop the session (terminal stop = command 9), once
    agent
        .wait_for(
            "the stop of the closed tunnel",
            mark,
            STEP,
            stop_of("sa", 9),
        )
        .await;
    // the other tunnel of the agent still relays
    agent.send_terminal("sa2", b"alive", 1).await;
    assert_eq!(
        recv_exact(&mut rx2, "the other tunnel's frame").await,
        b"alive"
    );
    assert!(!reading.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 1);
    let stops = agent
        .received_since(mark)
        .iter()
        .filter(|r| stop_of("sa", 9)(r).is_some())
        .count();
    assert_eq!(stops, 1, "the stop was sent more than once");
    assert!(hub.is_online(a).await);
    // counted once (VEZHA-171): the one tunnel that was closed, not the one that reads
    assert_eq!(hub.tunnel_relay_stats().stalled_closed, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_end_of_a_stream_stuck_on_its_own_stalled_consumer_is_cleaned_up_at_the_bound() {
    // VEZHA-241: the agent goes away while its stream task is stuck on a stalled consumer. Before,
    // the loop did not get to see the end of the stream (and the hub kept the dead registration
    // online) until the browser read again; now the stuck send ends at the bound, the loop sees
    // the end and the cleanup runs, with the browser still not reading.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_tunnel_send_timeout(Duration::from_millis(1000));
    let a = world.id("s_total");
    let mut agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let guard = hub
        .register_tunnel_with_stop(a, "sa".to_string(), tx, Some(9))
        .await;
    for n in 0..3u8 {
        agent.send_terminal("sa", &[n], 1).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let cleanups = hub.stream_cleanups();
    agent.disconnect();
    within("the cleanup of the stream at the bound", STEP, async {
        while hub.stream_cleanups() < cleanups + 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(!hub.is_online(a).await, "the dead stream stayed registered");
    assert!(guard.agent_stream_ended());
    assert_eq!(hub.tunnel_count().await, 0);
    // the consumer never read: it finds the queued frame, then the end
    assert_eq!(recv_exact(&mut rx, "the queued frame").await, vec![0]);
    assert_eq!(within("the closed channel", STEP, rx.recv()).await, None);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_slow_tunnel_consumer_that_keeps_reading_inside_the_bound_keeps_its_tunnel() {
    // VEZHA-241: the bound is per frame, not for the whole stream: a consumer that reads one frame
    // every 250 ms (a full channel for the whole run, 12 frames, 3 s in all: twice the bound of
    // 1.5 s) is slow, not stalled. Nothing is closed, nothing is lost, in order.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_tunnel_send_timeout(Duration::from_millis(1500));
    let a = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let guard = hub
        .register_tunnel_with_stop(a, "slow".to_string(), tx, Some(9))
        .await;
    let mark = agent.mark();
    for n in 0..12u8 {
        agent.send_terminal("slow", &[n], 1).await;
    }
    agent
        .send_telemetry({
            let mut t = sample_telemetry(a);
            t.seq = 905;
            t
        })
        .await;
    let mut got = Vec::new();
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        got.push(recv_exact(&mut rx, "a frame of the slow consumer").await);
    }
    assert_eq!(got, (0..12u8).map(|n| vec![n]).collect::<Vec<_>>());
    wait_sample(&hub, a, 905).await;
    assert!(!guard.agent_stream_ended(), "a slow reader was cut off");
    assert_eq!(hub.tunnel_count().await, 1);
    assert!(
        !agent
            .received_since(mark)
            .iter()
            .any(|r| stop_of("slow", 9)(r).is_some()),
        "the hub stopped the session of a consumer that was reading"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_healthy_bursty_tunnel_beside_a_stalled_one_keeps_every_frame_in_order_and_is_not_closed()
{
    // VEZHA-171 QA, the false-positive check of the bound: the stalled tunnel `sa` costs its agent
    // one bound and is closed; `burst`, a healthy tunnel of the SAME agent with frames queued when
    // the wait began (it takes a frame every 20 ms, a human pasting a screenful at a slow pace),
    // is not a stalled one: its consumer takes frames all through the wait, so it is not closed
    // with the stalled one, loses nothing and keeps order. `idle` holds nothing and is untouched.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_tunnel_send_timeout(Duration::from_millis(1500));
    let a = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let stalled = hub
        .register_tunnel_with_stop(a, "sa".to_string(), tx, Some(9))
        .await;
    let (tx_burst, mut rx_burst) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let burst = hub
        .register_tunnel_with_stop(a, "burst".to_string(), tx_burst, Some(9))
        .await;
    let (tx_idle, _rx_idle) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let idle = hub
        .register_tunnel_with_stop(a, "idle".to_string(), tx_idle, Some(9))
        .await;
    let mark = agent.mark();
    // the healthy consumer: one frame every 20 ms, from the start
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        while got.len() < 60 {
            match tokio::time::timeout(Duration::from_secs(20), rx_burst.recv()).await {
                Ok(Some(frame)) => got.push(frame),
                _ => break,
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        got
    });
    // frames into `burst` first (the first ones fill its channel, the agent is held back by the
    // slow reader without any stall), then the stalled tunnel's frames, then more for `burst`
    for n in 0..30u8 {
        agent.send_terminal("burst", &[n], 1).await;
    }
    for n in 0..3u8 {
        agent.send_terminal("sa", &[n], 1).await;
    }
    for n in 30..60u8 {
        agent.send_terminal("burst", &[n], 1).await;
    }
    agent
        .send_telemetry({
            let mut t = sample_telemetry(a);
            t.seq = 931;
            t
        })
        .await;
    let command = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.send_command(a, 10, std::collections::HashMap::new())
                .await
        })
    };
    // the stalled tunnel is closed at the bound and the agent goes on, behind `burst`'s own frames
    wait_sample(&hub, a, 931).await;
    let answer = within("the command result", STEP, command)
        .await
        .expect("the command task")
        .expect("the agent answers");
    assert!(answer.success);
    assert!(
        stalled.closed_for_stall(),
        "the stalled tunnel was not closed"
    );
    let got = within("the healthy tunnel's frames", STEP, reader)
        .await
        .expect("the reader");
    assert_eq!(
        got,
        (0..60u8).map(|n| vec![n]).collect::<Vec<_>>(),
        "the healthy tunnel lost frames or lost its order"
    );
    assert!(
        !burst.agent_stream_ended() && !idle.agent_stream_ended(),
        "a healthy tunnel was closed with the stalled one"
    );
    assert_eq!(hub.tunnel_count().await, 2);
    assert_eq!(hub.tunnel_relay_stats().stalled_closed, 1);
    let stops = agent.received_since(mark);
    assert_eq!(
        stops
            .iter()
            .filter(|r| stop_of("sa", 9)(r).is_some())
            .count(),
        1
    );
    assert!(
        !stops
            .iter()
            .any(|r| stop_of("burst", 9)(r).is_some() || stop_of("idle", 9)(r).is_some()),
        "the agent was told to stop a healthy session"
    );
    assert_eq!(recv_exact(&mut rx, "the queued frame").await, vec![0]);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_wedged_nats_connection_does_not_hold_the_agents_inbound_loop() {
    // VEZHA-171 QA: the stream task awaits the NATS publish of every sample it accepts. A client
    // whose connection is down and whose queue is full (here: never connected, four commands of
    // room, and the ingress's own subscriptions take some) used to hold the loop for good: no
    // telemetry stored, no command result, no cleanup at the end of the stream. The publish is
    // bounded now (dropped, counted, the NATS publishes pause) and the loop goes on.
    let world = World::create().await;
    // O1b integration (F3 of the O1b QA): the wedge is a bus that takes four publishes and holds the rest (`nats_stub::wedged_bus`); a
    // client that was never connected refuses at once now (`BusError::Down`) and would wedge nothing
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::wedged_bus(4)),
            redis: None,
        },
    )
    .await;
    let hub = world.app.state.agent_hub.clone();
    hub.set_nats_publish_bound(Duration::from_millis(500));
    let a = world.id("s_total");
    let mut agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    let started = std::time::Instant::now();
    for seq in 1..=20u64 {
        agent
            .send_telemetry({
                let mut t = sample_telemetry(a);
                t.seq = seq;
                t
            })
            .await;
    }
    let command = {
        let hub = hub.clone();
        tokio::spawn(async move {
            hub.send_command(a, 10, std::collections::HashMap::new())
                .await
        })
    };
    wait_sample(&hub, a, 20).await;
    let answer = within("the command result", STEP, command)
        .await
        .expect("the command task")
        .expect("the agent answers");
    assert!(answer.success);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "20 samples and a command took {:?} with a wedged NATS: more than one bound",
        started.elapsed()
    );
    assert!(hub.tunnel_relay_stats().nats_publish_dropped >= 1);
    // the end of the stream is cleaned up at once too
    let cleanups = hub.stream_cleanups();
    agent.disconnect();
    within("the cleanup of the stream", STEP, async {
        while hub.stream_cleanups() < cleanups + 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(!hub.is_online(a).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evicted_stream_stuck_on_a_stalled_tunnel_consumer_still_ends_and_cleans_up() {
    // VEZHA-175: the read loop of the old stream can be INSIDE a handler when it is evicted: a
    // tunnel frame waiting for room in the full channel of a consumer that stopped reading (see
    // `a_stalled_tunnel_consumer_freezes_only_its_own_agent`: it freezes that agent's whole loop).
    // The cancel must end the loop anyway (it is observed while a message is handled, not only
    // while waiting for the next one), or the evicted stream would live on, hold its channel and
    // never run its cleanup.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    // (VEZHA-241 QA) the loop is stuck until the eviction cancels it, not until the bound of the
    // wait for room (5 s) passes: on a machine that is starved for that long the stall would end
    // by itself first and the test would see a loop that made progress
    hub.set_tunnel_send_timeout(Duration::from_secs(3600));
    let server = world.id("s_total");
    let old = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    // capacity 1 stands for "the consumer's channel is full" (production: 2048); nobody reads it
    let (tx, _rx_nobody_reads) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let _guard = hub
        .register_tunnel_guarded(server, "stuck".to_string(), tx)
        .await;
    for n in 0..3u8 {
        old.send_terminal("stuck", &[n], 1).await;
    }
    old.send_telemetry({
        let mut t = sample_telemetry(server);
        t.seq = 901;
        t
    })
    .await;
    // the old loop is now inside the handler of the second frame (absence, bounded in real time)
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !hub.latest_telemetry(server)
            .await
            .is_some_and(|t| t.seq == 901),
        "the stuck stream made progress: the test does not stall its loop"
    );

    let cleanups = hub.stream_cleanups();
    let new = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    within("the stuck evicted stream's cleanup", STEP, async {
        while hub.stream_cleanups() < cleanups + 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    wait_stream_ended("the stuck evicted stream to end", &old).await;
    assert_eq!(notices_of(&old), 1);
    // and the new registration is intact, without the sample the stuck stream never stored
    assert!(hub.is_online(server).await);
    assert!(hub.latest_telemetry(server).await.is_none());
    assert!(!new.stream_ended());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn nats_relay() {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let hub = world.app.state.agent_hub.clone();
    let (a, b) = (world.id("s_total"), world.id("s_360"));
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    let failing = FakeAgent::connect(&ingress, b, AgentScript::Failing).await;
    wait_online(&hub, a).await;
    wait_online(&hub, b).await;
    within("the relay subscriptions", STEP, async {
        while nats
            .subscriptions()
            .iter()
            .filter(|s| s.contains(&a.to_string()) || s.contains(&b.to_string()))
            .count()
            < 6
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let mut lines: Vec<String> = Vec::new();
    let mut subjects: Vec<String> = nats
        .subscriptions()
        .into_iter()
        .filter(|s| s.contains(&a.to_string()))
        .collect();
    subjects.sort();
    lines.push(format!(
        "per connected server the ingress subscribes to: {subjects:?}"
    ));

    async fn request(client: &async_nats::Client, subject: String, payload: &str) -> String {
        let reply = within(
            "a NATS request",
            STEP,
            client.request(subject, payload.to_string().into()),
        )
        .await
        .expect("a reply");
        String::from_utf8_lossy(&reply.payload).into_owned()
    }
    let reply = request(
        &business,
        format!("vezha.cmd.{a}"),
        r#"{"command_type":10,"params":{"service_name":"nginx"}}"#,
    )
    .await;
    lines.push(format!(
        "request on vezha.cmd.<server> {{command_type 10}} -> {reply}"
    ));
    let reply = request(
        &business,
        format!("vezha.cmd.{b}"),
        r#"{"command_type":11}"#,
    )
    .await;
    lines.push(format!("request to an agent that refuses -> {reply}"));
    let reply = request(
        &business,
        format!("vezha.cmd.{a}"),
        r#"{"command_type":-5,"params":{},"extra":"ignored"}"#,
    )
    .await;
    lines.push(format!(
        "an unknown extra field and an odd command type are accepted -> {reply}"
    ));
    // a malformed request gets no reply at all (the requester would wait for its own timeout)
    let malformed = tokio::time::timeout(
        Duration::from_millis(400),
        business.request(format!("vezha.cmd.{a}"), "not json".to_string().into()),
    )
    .await;
    lines.push(format!(
        "a request that is not JSON: no reply within 400 ms: {}",
        malformed.is_err()
    ));
    assert!(malformed.is_err());

    // tunnel subjects: to-agent
    let mark = agent.mark();
    for (kind, payload) in [
        ("terminal-data", b"keys".to_vec()),
        ("terminal-resize", br#"{"cols":80,"rows":24}"#.to_vec()),
        ("vnc", vec![1, 2, 3]),
        ("start-terminal", vec![]),
        ("stop-terminal", vec![]),
        ("start-vnc", vec![]),
        ("stop-vnc", vec![]),
        ("start-docker-exec", b"container-1".to_vec()),
        ("stop-docker-exec", vec![]),
        ("unknown-kind", vec![]),
    ] {
        business
            .publish(
                format!("vezha.tunnel.{a}.to-agent.sess1.{kind}"),
                payload.into(),
            )
            .await
            .expect("publish");
    }
    // too short, and the wrong direction: ignored
    business
        .publish(format!("vezha.tunnel.{a}.to-agent.sess1"), "x".into())
        .await
        .unwrap();
    business
        .publish(format!("vezha.tunnel.{a}.from-agent.sess1.vnc"), "x".into())
        .await
        .unwrap();
    // a marker on the SAME subscription (one task handles it in order): once the agent has
    // it, everything published before it has been handled
    business
        .publish(
            format!("vezha.tunnel.{a}.to-agent.sess1.terminal-data"),
            "marker".into(),
        )
        .await
        .unwrap();
    agent
        .wait_for("the marker", mark, STEP, |r| match r {
            Received::TerminalData { data, .. } if data == b"marker" => Some(()),
            _ => None,
        })
        .await;
    let mut seen = agent.received_since(mark);
    seen.pop(); // the marker
    let got: Vec<String> = seen
        .iter()
        .map(|r| match r {
            Received::TerminalData {
                session_id,
                data,
                action,
            } => format!(
                "TerminalData session={session_id} action={action} {} bytes",
                data.len()
            ),
            Received::VncData {
                session_id,
                data,
                action,
            } => format!(
                "VncData session={session_id} action={action} {} bytes",
                data.len()
            ),
            Received::Command {
                command_type,
                params,
                ..
            } => format!(
                "Command type={command_type} params={:?}",
                params.iter().collect::<BTreeMap<_, _>>()
            ),
            other => format!("{other:?}"),
        })
        .collect();
    lines.push(format!(
        "vezha.tunnel.<server>.to-agent.<session>.<kind> became, in order:\n    {}",
        got.join("\n    ")
    ));

    // config relay
    let mark = agent.mark();
    business
        .publish(
            format!("vezha.config.{a}"),
            r#"{"active_collectors":[1,10],"process_entry_limit":50}"#.into(),
        )
        .await
        .expect("publish");
    let collectors = agent
        .wait_for("the relayed config update", mark, STEP, |r| match r {
            Received::ConfigUpdate { active_collectors } => Some(active_collectors.clone()),
            _ => None,
        })
        .await;
    lines.push(format!(
        "vezha.config.<server> {{active_collectors [1, 10], process_entry_limit 50}} -> ConfigUpdate with collectors {:?} (the cluster's system collectors, all of them here, plus the on-demand Processes the message asked for)",
        collectors.iter().map(|f| enum_name::<grpc::CollectionFeature>(*f)).collect::<Vec<_>>()
    ));

    // agent -> NATS: tunnel-out (VEZHA-174). The browser node (`business`) opens two sessions,
    // one for each of the two agents; only frames of the agent a session was opened for are
    // published, whatever session id an agent names.
    let (mark_a, mark_b) = (agent.mark(), failing.mark());
    for (server, session, kind) in [
        (a, "owned-by-a", "start-terminal"),
        (b, "owned-by-b", "start-vnc"),
    ] {
        business
            .publish(
                format!("vezha.tunnel.{server}.to-agent.{session}.{kind}"),
                Vec::new().into(),
            )
            .await
            .expect("publish");
    }
    // the start reaches its agent after the session is recorded (8 start terminal, 3 start vnc)
    let started = |wanted: i32, session: &'static str| {
        move |r: &Received| match r {
            Received::Command {
                command_type,
                params,
                ..
            } if *command_type == wanted
                && params.get("session_id").map(String::as_str) == Some(session) =>
            {
                Some(())
            }
            _ => None,
        }
    };
    agent
        .wait_for(
            "the start of a's session",
            mark_a,
            STEP,
            started(8, "owned-by-a"),
        )
        .await;
    failing
        .wait_for(
            "the start of b's session",
            mark_b,
            STEP,
            started(3, "owned-by-b"),
        )
        .await;
    // the other agent names the session of `a`, `a` names the session of the other agent and
    // sessions that were never opened: all dropped before NATS
    failing
        .send_terminal("owned-by-a", b"forged by the other agent", 1)
        .await;
    agent.send_vnc("owned-by-b", &[6, 6], 1).await;
    agent
        .send_terminal("any-session-at-all", b"output", 1)
        .await;
    agent.send_vnc("another-session", &[9, 9], 1).await;
    within("the refusals", STEP, async {
        while hub.tunnel_relay_stats().refused_foreign < 2
            || hub.tunnel_relay_stats().refused_unknown < 2
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // their own sessions go out
    agent.send_terminal("owned-by-a", b"output", 1).await;
    failing.send_vnc("owned-by-b", &[9, 9], 1).await;
    within("the tunnel-out messages", STEP, async {
        while nats.published_on("vezha.tunnel-out.").len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let mut out: Vec<String> = nats
        .published_on("vezha.tunnel-out.")
        .iter()
        .map(|p| format!("{} <- {} bytes", p.subject, p.payload.len()))
        .collect();
    out.sort();
    lines.push(format!(
        "agent -> NATS: a TerminalData / VncData is published on vezha.tunnel-out.<session>.<kind>.<server> only for a session a browser node opened for THAT agent (start-terminal / start-vnc on vezha.tunnel.<server>.to-agent.<session>); a session of the other agent, or one nobody opened, is dropped and counted (foreign {}, unknown {}):\n    {}",
        hub.tunnel_relay_stats().refused_foreign,
        hub.tunnel_relay_stats().refused_unknown,
        out.join("\n    ")
    ));

    // the relay outlives the agent
    drop(agent);
    wait_offline(&hub, a).await;
    let reply = request(
        &business,
        format!("vezha.cmd.{a}"),
        r#"{"command_type":10}"#,
    )
    .await;
    lines.push(format!(
        "after the agent left, a request on its subject -> {reply} (the relay stays subscribed)"
    ));
    drop(failing);
    let text = format!(
        "gRPC AgentControl: the NATS relay the ingress runs per connected server, against the NATS\n\
         stub, with a second client playing business-api. Authentication of NATS itself is\n\
         infrastructure, not code (see UNCOVERED_BEHAVIOURS).\n\n{}",
        lines.join("\n\n")
    );
    record("nats_relay", &world.norm().text(&text));
}

/// VEZHA-155 through the real service: a browser node holding a viewer of the web collectors says
/// so in the `web_stats_viewers` field of its `vezha.config.<server>` message. Its `active_collectors`
/// list always names the web collectors (a browser node has no cluster policy, so it carries the
/// default list), so the list alone must switch nothing on: the ingress node, whose cluster policy
/// lists the CPU collector only here, runs the web collectors exactly while the field is true.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_web_collectors_follow_the_web_stats_viewer_field_of_a_relayed_config() {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let hub = world.app.state.agent_hub.clone();
    let a = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&hub, a).await;
    within("the config relay subscription", STEP, async {
        while !nats
            .subscriptions()
            .iter()
            .any(|s| s == &format!("vezha.config.{a}"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    hub.set_cluster_collectors(a, vec!["cpu".to_string()]).await;
    let web = grpc::CollectionFeature::WebStats as i32;
    let cpu = grpc::CollectionFeature::Cpu as i32;
    // (the message a browser node sends, the collectors the agent is then told to run)
    let cases: [(&str, Vec<i32>); 4] = [
        // the default list of a browser node with no web viewer: the web collectors stay off
        (
            r#"{"active_collectors":[10,11,12,13,14,15,16],"process_entry_limit":0}"#,
            vec![cpu],
        ),
        // the same list with a web viewer: on
        (
            r#"{"active_collectors":[10,11,12,13,14,15,16],"process_entry_limit":0,"web_stats_viewers":true}"#,
            vec![cpu, web],
        ),
        // the viewer left: off again
        (
            r#"{"active_collectors":[10,11,12,13,14,15,16],"process_entry_limit":0,"web_stats_viewers":false}"#,
            vec![cpu],
        ),
        // a browser node of an older version sends no field: no viewer
        (
            r#"{"active_collectors":[10,16],"process_entry_limit":0}"#,
            vec![cpu],
        ),
    ];
    for (message, expected) in cases {
        let mark = agent.mark();
        business
            .publish(format!("vezha.config.{a}"), message.into())
            .await
            .expect("publish");
        let collectors = agent
            .wait_for("the relayed config update", mark, STEP, |r| match r {
                Received::ConfigUpdate { active_collectors } => Some(active_collectors.clone()),
                _ => None,
            })
            .await;
        assert_eq!(collectors, expected, "{message}");
    }
}

/// VEZHA-155 QA: the whole chain across two nodes, not just the ingress half. A second hub plays the
/// browser node (it has a NATS client and no agent of its own), its viewers go out as
/// `vezha.config.<server>` messages through the NATS stub, and the ingress node's relay turns them
/// into the config updates the agent gets. The cluster policy lists the CPU collector only, so the
/// agent runs the web collectors exactly while a viewer of EITHER node holds them (the last message
/// of the browser node must not switch off a collector that a local viewer of the ingress node
/// still holds), and the other on-demand collector of the same message (containers) is neither
/// started nor stopped by the web viewer.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_web_viewer_of_a_browser_node_and_one_of_the_ingress_node_share_the_agents_web_collectors()
 {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let ingress_hub = world.app.state.agent_hub.clone();
    let browser_hub = crate::grpc_modes::AgentHub::new();
    browser_hub
        .set_nats_for_config(crate::nats_stub::bus_of(&business))
        .await;
    let a = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, a, AgentScript::Obliging).await;
    wait_online(&ingress_hub, a).await;
    within("the config relay subscription", STEP, async {
        while !nats
            .subscriptions()
            .iter()
            .any(|s| s == &format!("vezha.config.{a}"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // the cluster policy lists the CPU collector only: in the hub now, and in the database, so that
    // the 30 s policy refresh of the ingress (which re-reads it) keeps it that way
    world
        .exec("UPDATE clusters SET enabled_collectors_json = '[\"cpu\"]';")
        .await;
    ingress_hub
        .set_cluster_collectors(a, vec!["cpu".to_string()])
        .await;
    let (cpu, containers, web) = (
        grpc::CollectionFeature::Cpu as i32,
        grpc::CollectionFeature::Containers as i32,
        grpc::CollectionFeature::WebStats as i32,
    );
    // the next config update the agent gets after `mark`
    let next = |mark: usize| {
        let agent = &agent;
        async move {
            agent
                .wait_for("a config update", mark, STEP, |r| match r {
                    Received::ConfigUpdate { active_collectors } => Some(active_collectors.clone()),
                    _ => None,
                })
                .await
        }
    };
    // a containers viewer of the browser node: only containers
    let mark = agent.mark();
    browser_hub.increment_viewers(a, "containers").await;
    assert_eq!(next(mark).await, vec![cpu, containers]);
    // a web viewer of the browser node: the web collectors join, containers stay
    let mark = agent.mark();
    browser_hub.increment_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers, web]);
    // it leaves: after the debounce the web collectors go, containers stay
    let mark = agent.mark();
    let left = std::time::Instant::now();
    browser_hub.decrement_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers]);
    assert!(left.elapsed() >= Duration::from_millis(4500), "no debounce");
    // a viewer of the ingress node itself (its own hub, the direct connection): on again
    let mark = agent.mark();
    ingress_hub.increment_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers, web]);
    // the browser node's viewer comes and goes: its last message says "no web viewer", and the
    // collectors stay on for the viewer of the ingress node
    let mark = agent.mark();
    browser_hub.increment_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers, web]);
    let mark = agent.mark();
    let left = std::time::Instant::now();
    browser_hub.decrement_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers, web]);
    assert!(left.elapsed() >= Duration::from_millis(4500), "no debounce");
    // the ingress node's viewer leaves: now they go
    let mark = agent.mark();
    ingress_hub.decrement_viewers(a, "web_stats").await;
    assert_eq!(next(mark).await, vec![cpu, containers]);
    // and the last containers viewer of the browser node
    let mark = agent.mark();
    browser_hub.decrement_viewers(a, "containers").await;
    assert_eq!(next(mark).await, vec![cpu]);
}

/// VEZHA-240 through the real service: the stream task of the ingress tells the browser node, over
/// NATS, when the stream that runs a relayed session ends or is replaced. A browser node (a second
/// NATS client) starts sessions on the agent's stream; the end of the stream publishes
/// `vezha.tunnel-out.<session>.closed.<server>` with an empty body; a newer stream's replacement
/// closes only the sessions of the stream it replaced.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_ingress_tells_the_browser_node_when_the_stream_of_a_relayed_session_ends() {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let closed_of = |session: &str| {
        nats.published_on(&format!("vezha.tunnel-out.{session}.closed."))
            .into_iter()
            .map(|p| (p.subject, p.payload))
            .collect::<Vec<_>>()
    };
    // a browser node starts a terminal session `session` on the stream of `agent`
    async fn start(
        business: &async_nats::Client,
        server: Uuid,
        agent: &FakeAgent,
        session: &'static str,
    ) {
        let mark = agent.mark();
        business
            .publish(
                format!("vezha.tunnel.{server}.to-agent.{session}.start-terminal"),
                Vec::new().into(),
            )
            .await
            .expect("publish");
        agent
            .wait_for("the start of the session", mark, STEP, |r| match r {
                Received::Command {
                    command_type: 8,
                    params,
                    ..
                } if params.get("session_id").map(String::as_str) == Some(session) => Some(()),
                _ => None,
            })
            .await;
    }

    // the end of a stream
    let first = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let generation = wait_generation_after(&hub, server, 0).await;
    start(&business, server, &first, "ends-with-stream").await;
    assert!(closed_of("ends-with-stream").is_empty(), "live: not closed");
    drop(first);
    wait_offline(&hub, server).await;
    within("the closed message", STEP, async {
        while closed_of("ends-with-stream").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(
        closed_of("ends-with-stream"),
        vec![(
            format!("vezha.tunnel-out.ends-with-stream.closed.{server}"),
            Vec::new()
        )]
    );

    // the replacement of a stream: the old stream's session is closed, the new one's is not
    let old = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    let generation = wait_generation_after(&hub, server, generation).await;
    start(&business, server, &old, "old-stream").await;
    let newer = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_generation_after(&hub, server, generation).await;
    within("the closed message of the replaced stream", STEP, async {
        while closed_of("old-stream").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    start(&business, server, &newer, "new-stream").await;
    wait_stream_ended("the replaced stream to end", &old).await;
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert_eq!(closed_of("old-stream").len(), 1, "told once");
    assert!(
        closed_of("new-stream").is_empty(),
        "the end of the old stream closed a session of the new one"
    );
    drop(newer);
    within("the closed message of the new stream", STEP, async {
        while closed_of("new-stream").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// VEZHA-240 QA, the case the replace test above cannot reach: the cleanup of the OLD stream runs
/// AFTER the new stream registered a session. There the old stream is evicted at once, so its
/// cleanup is over before any session of the new stream starts. Here the flap breaker (three
/// evictions per minute) refuses the fourth eviction: the older stream stays open, the new stream
/// starts its session, and only THEN the older stream ends (its cleanup is the late one, through
/// the real service). It must close nothing of the newer stream, which is closed by its own end.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_late_end_of_an_unevicted_older_stream_closes_no_session_of_the_newer_stream() {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let closed_of = |session: &str| {
        nats.published_on(&format!("vezha.tunnel-out.{session}.closed."))
            .len()
    };
    async fn start(
        business: &async_nats::Client,
        server: Uuid,
        agent: &FakeAgent,
        session: &'static str,
    ) {
        let mark = agent.mark();
        business
            .publish(
                format!("vezha.tunnel.{server}.to-agent.{session}.start-terminal"),
                Vec::new().into(),
            )
            .await
            .expect("publish");
        agent
            .wait_for("the start of the session", mark, STEP, |r| match r {
                Received::Command {
                    command_type: 8,
                    params,
                    ..
                } if params.get("session_id").map(String::as_str) == Some(session) => Some(()),
                _ => None,
            })
            .await;
    }

    // three evictions use up the breaker
    let mut current = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    let mut generation = hub.current_generation(server).await.expect("registered");
    for n in 1..=3 {
        let next = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
        generation = wait_generation_after(&hub, server, generation).await;
        wait_stream_ended(&format!("eviction {n}"), &current).await;
        current = next;
    }
    // a session on the stream that is about to be replaced WITHOUT being evicted
    start(&business, server, &current, "on-the-older-stream").await;
    let newer = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_generation_after(&hub, server, generation).await;
    within("the closed message of the replaced stream", STEP, async {
        while closed_of("on-the-older-stream") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        !current.stream_ended(),
        "the breaker must have refused the eviction (the older stream stays open)"
    );
    // the NEW stream starts its session while the older one is still open ...
    start(&business, server, &newer, "on-the-newer-stream").await;
    // ... and only now does the older stream end: its cleanup is the late one
    let cleanups = hub.stream_cleanups();
    drop(current);
    within("the cleanup of the older stream", STEP, async {
        while hub.stream_cleanups() == cleanups {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
    assert_eq!(closed_of("on-the-older-stream"), 1, "told once");
    assert_eq!(
        closed_of("on-the-newer-stream"),
        0,
        "the late end of the older stream closed a session of the newer stream"
    );
    assert!(
        hub.is_online(server).await,
        "the newer stream still owns the server"
    );
    // the newer stream's own end closes its session
    drop(newer);
    within("the closed message of the newer stream", STEP, async {
        while closed_of("on-the-newer-stream") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// A TCP forwarder in front of the ingress that can be told to swallow every
/// byte (a network that silently stops delivering): the peers never see a reset.
struct Blackhole {
    addr: std::net::SocketAddr,
    frozen: Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Blackhole {
    async fn start(upstream: std::net::SocketAddr) -> Blackhole {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = frozen.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let Ok(server) = tokio::net::TcpStream::connect(upstream).await else {
                    continue;
                };
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = server.into_split();
                let f1 = flag.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    while let Ok(n) = cr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if !f1.load(std::sync::atomic::Ordering::SeqCst)
                            && sw.write_all(&buf[..n]).await.is_err()
                        {
                            break;
                        }
                    }
                });
                let f2 = flag.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if !f2.load(std::sync::atomic::Ordering::SeqCst)
                            && cw.write_all(&buf[..n]).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        Blackhole { addr, frozen, task }
    }

    fn freeze(&self) {
        self.frozen.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for Blackhole {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_healthy_idle_agent_stays_registered_and_a_silent_network_is_noticed_only_by_the_h2_keepalive()
 {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let healthy = world.id("s_total");
    let agent = FakeAgent::connect(&ingress, healthy, AgentScript::Obliging).await;
    wait_online(&hub, healthy).await;
    // an hour of stream time with no message from the agent: the ingress has no idle
    // timeout and no application heartbeat; the h2 keep-alive pings are answered by the client
    jump_clock(Duration::from_secs(3600)).await;
    let result = answer_hub_command(&hub, healthy, 10, Default::default())
        .await
        .expect("a command after an idle hour");
    assert!(result.success);
    assert!(hub.is_online(healthy).await);
    assert!(!agent.stream_ended());

    // a network that stops delivering: the agent's side looks alive, nothing arrives. The
    // server notices only through its h2 keep-alive (ping every 15 s, 20 s to answer).
    let silent = world.id("s_360");
    let proxy = Blackhole::start(ingress.addr()).await;
    let channel = tonic::transport::Channel::from_shared(format!("http://{}", proxy.addr))
        .unwrap()
        .connect()
        .await
        .expect("connect through the proxy");
    let behind = FakeAgent::connect_on(
        channel,
        default_hello(silent),
        AgentScript::Obliging,
        silent,
    )
    .await;
    wait_online(&hub, silent).await;
    proxy.freeze();
    jump_clock(Duration::from_secs(10)).await;
    assert!(
        hub.is_online(silent).await,
        "10 s of silence: no ping is due yet"
    );
    jump_clock(Duration::from_secs(10)).await; // 20 s: the ping went out at 15 s, unanswered
    assert!(
        hub.is_online(silent).await,
        "20 s: the 20 s ping timeout has not elapsed yet"
    );
    jump_clock(Duration::from_secs(20)).await; // 40 s: past 15 + 20
    wait_offline(&hub, silent).await;
    assert!(
        hub.is_online(healthy).await,
        "the healthy agent is not affected"
    );
    drop(behind);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forty_silent_connections_and_forty_rejected_streams_are_all_closed_after_an_hour() {
    // VEZHA-170: this was the proof of the bug (40 connections that never say hello, and 40
    // streams whose hello was REJECTED, all still open after an hour of stream time). The
    // hello deadline and the linger after a rejection close every one of them. The per-peer
    // limits are switched off here (80 streams of one address would meet them): this is the
    // proof of the deadline and the linger alone; the limits have their own tests below.
    let world = World::create().await;
    let ingress = unlimited_ingress(&world).await;
    let mut pending: Vec<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<OpenStream, tonic::Status>>>>,
    > = Vec::new();
    for _ in 0..40 {
        let channel = ingress.channel().await;
        pending.push(Box::pin(OpenStream::start_raw(channel, None, &[])));
    }
    let mut rejected: Vec<OpenStream> = Vec::new();
    for _ in 0..40 {
        let mut hello = default_hello(Uuid::new_v4());
        hello.agent_version = "probe".to_string();
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("open");
        let welcome = stream.welcome().await;
        assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
        rejected.push(stream);
    }
    for future in pending.iter_mut() {
        assert!(futures_util::poll!(future.as_mut()).is_pending());
    }
    wait_streams(&ingress, 80).await; // 40 waiting for a hello, 40 lingering after a rejection
    jump_clock(Duration::from_secs(3600)).await;
    let mut still_pending = 0;
    for future in pending.iter_mut() {
        if futures_util::poll!(future.as_mut()).is_pending() {
            still_pending += 1;
        }
    }
    assert_eq!(
        still_pending, 0,
        "a connection with no hello is closed at the deadline, not waited for forever"
    );
    for stream in rejected.iter_mut() {
        // the stream was told why (above) and is now closed, not held open
        assert!(
            matches!(stream.poll_now().await, Inbound::Closed),
            "a rejected stream is closed"
        );
    }
    assert_eq!(world.app.state.agent_hub.connected_count().await, 0);
    wait_streams(&ingress, 0).await;
    let stats = ingress.guard().stats();
    assert_eq!(stats.hello_timeouts, 40, "{stats:?}");
    assert_eq!(stats.rejects_closed_by_linger, 40, "{stats:?}");
}

/// An ingress with the per-peer limits switched off (the deadline and the linger stay).
async fn unlimited_ingress(world: &World) -> Ingress {
    ingress_with(world, 0, 0, 0).await
}

/// An ingress with the given per-peer limits (0 = none) and `TRUSTED_PROXY_COUNT`.
async fn ingress_with(
    world: &World,
    max_unauthenticated: usize,
    max_streams: usize,
    trusted_proxy_count: usize,
) -> Ingress {
    Ingress::start_guarded(
        &world.app.state,
        IngressOptions::default(),
        super::grpc_modes::IngressLimits {
            max_unauthenticated,
            max_streams,
            ..Default::default()
        },
        trusted_proxy_count,
    )
    .await
}

/// Waits (real time, bounded) until the ingress holds exactly `open` streams. Streams are held
/// from the moment the call reaches the handler, so a test that moves the clock waits for this
/// first (the hello clock of a stream starts when its handler does), and a test that ends a
/// stream waits for this to see the slot come back.
async fn wait_streams(ingress: &Ingress, open: u64) {
    let guard = ingress.guard().clone();
    within("the ingress to hold the expected streams", STEP, async {
        while guard.stats().open_streams != open {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// A call to the ingress that has not been answered (yet).
type Call = std::pin::Pin<Box<dyn std::future::Future<Output = Result<OpenStream, tonic::Status>>>>;

/// A call that never says hello, with `metadata`, polled once so that it is sent.
async fn silent_call(channel: tonic::transport::Channel, metadata: &[(&str, &str)]) -> Call {
    let mut call: Call = Box::pin(OpenStream::start_raw(channel, None, metadata));
    assert!(futures_util::poll!(call.as_mut()).is_pending());
    call
}

/// What a call that has ended says (`None` while it is open).
async fn ended(call: &mut Call) -> Option<tonic::Status> {
    match futures_util::poll!(call.as_mut()) {
        std::task::Poll::Pending => None,
        std::task::Poll::Ready(Ok(_)) => panic!("a stream with no hello was answered"),
        std::task::Poll::Ready(Err(status)) => Some(status),
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_silent_connection_is_closed_with_a_status_at_the_hello_deadline() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let channel = ingress.channel().await;
    let mut call = silent_call(channel, &[]).await;
    wait_streams(&ingress, 1).await;
    jump_clock(Duration::from_secs(9)).await;
    assert!(
        futures_util::poll!(call.as_mut()).is_pending(),
        "9 s: the 10 s deadline has not passed"
    );
    jump_clock(Duration::from_secs(2)).await;
    match futures_util::poll!(call.as_mut()) {
        std::task::Poll::Ready(Err(status)) => {
            assert_eq!(status.code(), tonic::Code::DeadlineExceeded, "{status:?}");
            assert!(
                status.message().contains("no hello received in time"),
                "{status:?}"
            );
        }
        std::task::Poll::Ready(Ok(_)) => panic!("11 s: the stream is open, not closed"),
        std::task::Poll::Pending => panic!("11 s: still waiting: the stream is not closed"),
    }
    wait_streams(&ingress, 0).await;
    assert_eq!(ingress.guard().stats().hello_timeouts, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rejected_stream_gets_its_reason_and_is_then_closed_within_the_linger() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut hello = default_hello(Uuid::new_v4());
    hello.agent_version = "probe".to_string();
    let mut stream = ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open");
    // the reason is delivered ...
    let welcome = stream.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
    assert_eq!(welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL);
    // ... and the stream does not stay: 1 s in it is still within the linger, 4 s is not
    jump_clock(Duration::from_secs(1)).await;
    assert!(matches!(stream.poll_now().await, Inbound::Silent));
    jump_clock(Duration::from_secs(3)).await;
    assert!(
        matches!(stream.poll_now().await, Inbound::Closed),
        "closed after the linger"
    );
    assert_eq!(world.app.state.agent_hub.connected_count().await, 0);
    wait_streams(&ingress, 0).await;
    assert_eq!(ingress.guard().stats().rejects_closed_by_linger, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rejected_stream_whose_client_hangs_up_gives_its_slot_back_at_once() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut hello = default_hello(Uuid::new_v4());
    hello.agent_version = "probe".to_string();
    let mut stream = ingress
        .open_stream(Some(hello_message(hello)), &[])
        .await
        .expect("open");
    assert_eq!(
        stream.welcome().await.admission,
        grpc::AdmissionStatus::Rejected as i32
    );
    wait_streams(&ingress, 1).await;
    stream.close_send();
    drop(stream);
    wait_streams(&ingress, 0).await;
    assert_eq!(
        ingress.guard().stats().rejects_closed_by_linger,
        0,
        "closed by the client, not by the linger bound"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_peer_over_the_unauthenticated_limit_is_refused_at_once_and_has_its_slots_back_after_the_deadline()
 {
    let world = World::create().await;
    let ingress = ingress_with(&world, 3, 0, 0).await;
    let mut silent = Vec::new();
    for _ in 0..3 {
        silent.push(silent_call(ingress.channel().await, &[]).await);
    }
    wait_streams(&ingress, 3).await;
    // the 4th stream of the same peer is refused at once, with a clear status, and takes no slot
    let refused = within(
        "the refusal",
        STEP,
        OpenStream::start_raw(ingress.channel().await, None, &[]),
    )
    .await;
    let status = refused.err().expect("refused");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    assert!(
        status
            .message()
            .contains("too many unauthenticated streams"),
        "{status:?}"
    );
    assert_eq!(ingress.guard().stats().refused_unauthenticated, 1);
    assert_eq!(ingress.guard().stats().open_streams, 3);
    // the three that wait are closed at the deadline ...
    jump_clock(Duration::from_secs(11)).await;
    for call in silent.iter_mut() {
        let status = ended(call).await.expect("closed at the deadline");
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
    }
    wait_streams(&ingress, 0).await;
    // ... and the peer can connect again: the slots came back
    let agent = FakeAgent::connect(&ingress, world.id("s_total"), AgentScript::Obliging).await;
    assert!(!agent.stream_ended());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn rejected_streams_count_against_the_unauthenticated_limit_while_they_linger() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 2, 0, 0).await;
    let mut lingering = Vec::new();
    for _ in 0..2 {
        let mut hello = default_hello(Uuid::new_v4());
        hello.agent_version = "probe".to_string();
        let mut stream = ingress
            .open_stream(Some(hello_message(hello)), &[])
            .await
            .expect("open");
        assert_eq!(
            stream.welcome().await.admission,
            grpc::AdmissionStatus::Rejected as i32
        );
        lingering.push(stream);
    }
    // a flood of bad hellos from one peer holds at most two streams, 3 s each
    let refused = ingress
        .open_stream(Some(hello_message(default_hello(Uuid::new_v4()))), &[])
        .await;
    assert_eq!(
        refused.err().expect("refused").code(),
        tonic::Code::ResourceExhausted
    );
    jump_clock(Duration::from_secs(4)).await;
    for stream in lingering.iter_mut() {
        assert!(matches!(stream.poll_now().await, Inbound::Closed));
    }
    wait_streams(&ingress, 0).await;
    let mut again = ingress
        .open_stream(Some(hello_message(default_hello(Uuid::new_v4()))), &[])
        .await
        .expect("the slots are back");
    assert_eq!(
        again.welcome().await.admission,
        grpc::AdmissionStatus::Rejected as i32
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_limit_is_per_peer_and_the_peer_is_decided_by_the_trusted_proxy_rule() {
    // one proxy in front: the peer is the entry the proxy appended (the last one)
    let world = World::create().await;
    let ingress = ingress_with(&world, 2, 0, 1).await;
    let mut held = Vec::new();
    for forwarded in ["198.51.100.1", "7.7.7.7, 198.51.100.1"] {
        held.push(silent_call(ingress.channel().await, &[("x-forwarded-for", forwarded)]).await);
    }
    wait_streams(&ingress, 2).await;
    // the same peer again, even with another forged entry to the left: refused
    for forwarded in ["198.51.100.1", "8.8.8.8, 198.51.100.1"] {
        let refused = within(
            "the refusal",
            STEP,
            OpenStream::start_raw(
                ingress.channel().await,
                None,
                &[("x-forwarded-for", forwarded)],
            ),
        )
        .await;
        assert_eq!(
            refused.err().expect("refused").code(),
            tonic::Code::ResourceExhausted,
            "{forwarded}"
        );
    }
    // another peer does not share the limit
    held.push(
        silent_call(
            ingress.channel().await,
            &[("x-forwarded-for", "198.51.100.2")],
        )
        .await,
    );
    held.push(
        silent_call(
            ingress.channel().await,
            &[("x-forwarded-for", "198.51.100.2")],
        )
        .await,
    );
    // and a call the proxy did not write an entry for cannot be told apart: no per-peer limit
    for _ in 0..4 {
        held.push(silent_call(ingress.channel().await, &[]).await);
    }
    wait_streams(&ingress, 8).await;
    assert_eq!(ingress.guard().stats().refused_unauthenticated, 2);
    jump_clock(Duration::from_secs(11)).await;
    for call in held.iter_mut() {
        assert!(
            ended(call).await.is_some(),
            "every silent call is closed at the deadline"
        );
    }
    wait_streams(&ingress, 0).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn without_a_trusted_proxy_the_tcp_peer_is_limited_and_a_forwarded_header_is_not_believed() {
    // TRUSTED_PROXY_COUNT 0: the TCP peer (loopback here) is the peer; a call that carries
    // X-Forwarded-For cannot be told apart (a proxy is in front and the setting is missing): it
    // has no per-peer limit, exactly as the enrolment limit (VEZHA-230)
    let world = World::create().await;
    let ingress = ingress_with(&world, 2, 0, 0).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(silent_call(ingress.channel().await, &[]).await);
    }
    wait_streams(&ingress, 2).await;
    let refused = within(
        "the refusal",
        STEP,
        OpenStream::start_raw(ingress.channel().await, None, &[]),
    )
    .await;
    assert_eq!(
        refused.err().expect("refused").code(),
        tonic::Code::ResourceExhausted
    );
    // the forged header neither escapes the TCP peer's limit nor gets a bucket of its own
    for forwarded in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        held.push(silent_call(ingress.channel().await, &[("x-forwarded-for", forwarded)]).await);
    }
    wait_streams(&ingress, 5).await;
    jump_clock(Duration::from_secs(11)).await;
    for call in held.iter_mut() {
        assert!(ended(call).await.is_some());
    }
    wait_streams(&ingress, 0).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_peer_over_the_total_limit_is_refused_instead_of_admitted_and_slots_come_back() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 0, 2, 0).await;
    let hub = world.app.state.agent_hub.clone();
    let first = FakeAgent::connect(&ingress, world.id("s_total"), AgentScript::Obliging).await;
    let second = FakeAgent::connect(&ingress, world.id("s_360"), AgentScript::Obliging).await;
    wait_streams(&ingress, 2).await;
    // a third server's agent from the same peer: refused (no Welcome, a status)
    let third = ingress
        .open_stream(Some(hello_message(default_hello(world.id("s_720")))), &[])
        .await;
    let status = third.err().expect("refused");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    assert!(status.message().contains("too many streams"), "{status:?}");
    assert!(!hub.is_online(world.id("s_720")).await, "never registered");
    assert_eq!(ingress.guard().stats().refused_streams, 1);
    assert_eq!(
        ingress.guard().stats().open_streams,
        2,
        "the refused stream took no slot"
    );
    // one agent goes away: its slot comes back and the third is admitted
    drop(second);
    wait_streams(&ingress, 1).await;
    let third = FakeAgent::connect(&ingress, world.id("s_720"), AgentScript::Obliging).await;
    wait_streams(&ingress, 2).await;
    assert!(hub.is_online(world.id("s_720")).await);
    assert!(!first.stream_ended());
    drop((first, third));
    wait_streams(&ingress, 0).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_reconnecting_is_not_blocked_by_its_own_stale_stream_at_the_limit() {
    // the peer is at its limit of ONE admitted stream: the agent of s_total reconnects while the
    // server still holds its old stream (a drop the server has not noticed yet): the new
    // stream replaces the old one (eviction, unchanged) and is let through; another server's
    // agent from the same peer is still refused
    let world = World::create().await;
    let ingress = ingress_with(&world, 0, 1, 0).await;
    let hub = world.app.state.agent_hub.clone();
    let sid = world.id("s_total");
    let old = FakeAgent::connect(&ingress, sid, AgentScript::Obliging).await;
    wait_streams(&ingress, 1).await;
    let new = FakeAgent::connect(&ingress, sid, AgentScript::Obliging).await;
    // the old stream is evicted and ends; its slot comes back; exactly the new stream remains
    within("the old stream to end", STEP, async {
        while !old.stream_ended() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    wait_streams(&ingress, 1).await;
    assert!(hub.is_online(sid).await);
    assert!(!new.stream_ended());
    assert_eq!(ingress.guard().stats().refused_streams, 0);
    let other = ingress
        .open_stream(Some(hello_message(default_hello(world.id("s_360")))), &[])
        .await;
    assert_eq!(
        other.err().expect("refused").code(),
        tonic::Code::ResourceExhausted,
        "the limit still holds for a different server"
    );
    // and the reconnected agent still works
    let result = answer_hub_command(&hub, sid, 10, Default::default())
        .await
        .expect("a command reaches the new stream");
    assert!(result.success);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_slot_of_a_stream_comes_back_on_every_way_out() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 4, 4, 0).await;
    // hello accepted, then the agent goes away
    let agent = FakeAgent::connect(&ingress, world.id("s_total"), AgentScript::Obliging).await;
    wait_streams(&ingress, 1).await;
    assert_eq!(
        ingress.guard().stats().unauthenticated_streams,
        0,
        "admitted"
    );
    drop(agent);
    wait_streams(&ingress, 0).await;
    // a first message that is not a hello: the handler returns an error
    let wrong = ingress
        .open_stream(Some(telemetry_frame(Uuid::new_v4(), 1)), &[])
        .await;
    assert_eq!(
        wrong.err().expect("refused").code(),
        tonic::Code::InvalidArgument
    );
    wait_streams(&ingress, 0).await;
    // a first message that cannot be decoded
    let garbage =
        OpenStream::start_raw(ingress.channel().await, Some(vec![0xff, 0xff, 0xff]), &[]).await;
    assert!(garbage.is_err());
    wait_streams(&ingress, 0).await;
    // the client half-closes without a hello
    let closed = OpenStream::start_closed(ingress.channel().await, None, &[]).await;
    assert!(
        closed.is_ok(),
        "an empty stream is answered with an empty one"
    );
    wait_streams(&ingress, 0).await;
    // the client resets the call before any hello (the handler is dropped by tonic)
    let call = silent_call(ingress.channel().await, &[]).await;
    wait_streams(&ingress, 1).await;
    drop(call);
    wait_streams(&ingress, 0).await;
    // no hello in time
    let mut silent = silent_call(ingress.channel().await, &[]).await;
    wait_streams(&ingress, 1).await;
    jump_clock(Duration::from_secs(11)).await;
    assert!(ended(&mut silent).await.is_some());
    wait_streams(&ingress, 0).await;
    // three agents at once, all admitted and then gone (the refusal at the total limit, the
    // other exit of the handler, is in the test of the total limit)
    let held: Vec<_> = futures_util::future::join_all(
        ["s_total", "s_360", "s_720"]
            .map(|name| FakeAgent::connect(&ingress, world.id(name), AgentScript::Obliging)),
    )
    .await;
    wait_streams(&ingress, 3).await;
    drop(held);
    wait_streams(&ingress, 0).await;
    let stats = ingress.guard().stats();
    assert_eq!(stats.unauthenticated_streams, 0, "{stats:?}");
    assert_eq!(ingress.guard().tracked_peers(), 0);
}

// ---------------------------------------------------------------------------------------------
// VEZHA-170 QA: the ingress protection against a client that writes the call by hand
// (`raw_h2`): the hello deadline covers the WHOLE hello and the admission, the linger holds
// against a client that does not read, the limits do not lock agents out behind a proxy.
// ---------------------------------------------------------------------------------------------

// QA170-BLACKBOX-BEGIN (these need nothing of the ingress guard: the same tests run on the base)

/// A hello of about 480 bytes (a long agent version) as one gRPC message.
fn padded_hello_bytes(server: Uuid) -> Vec<u8> {
    let mut hello = default_hello(server);
    hello.agent_version = "x".repeat(400);
    super::raw_h2::grpc_message(&prost::Message::encode_to_vec(&hello_message(hello)))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_hello_dribbled_one_byte_a_second_is_cut_at_the_deadline_not_reset_per_byte() {
    // slowloris: a VALID hello, one byte per DATA frame, one frame per second, 480 s in all.
    // The deadline covers the whole hello: the call is cut within about 10 s, long before the
    // last byte (a deadline that restarted per byte or per frame would admit this agent)
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let sid = world.id("s_total");
    let bytes = padded_hello_bytes(sid);
    let raw = RawH2::connect(ingress.addr(), None).await;
    raw.open_call(&[]).await;
    let mut cut_after = None;
    for (i, byte) in bytes.iter().enumerate() {
        raw.send_data(&[*byte], false).await;
        jump_clock(Duration::from_secs(1)).await;
        RawH2::settle().await;
        if raw.state().over() {
            cut_after = Some(i + 1);
            break;
        }
    }
    let state = raw.state();
    assert!(
        cut_after.is_some_and(|seconds| (10..=13).contains(&seconds)),
        "a hello dribbled for {} s was not cut at the 10 s deadline (cut after {cut_after:?} s; \
         welcome {:?}, state {state:?})",
        bytes.len(),
        raw.welcome().map(|w| w.admission),
    );
    assert!(
        raw.welcome().is_none(),
        "no Welcome for a hello that was cut"
    );
    assert!(
        !hub.is_online(sid).await,
        "the dribbling client was never registered"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_half_a_hello_then_silence_is_cut_at_the_deadline() {
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let bytes = padded_hello_bytes(world.id("s_total"));
    let raw = RawH2::connect(ingress.addr(), None).await;
    raw.open_call(&[]).await;
    raw.send_data(&bytes[..bytes.len() / 2], false).await;
    RawH2::settle().await;
    jump_clock(Duration::from_secs(9)).await;
    RawH2::settle().await;
    assert!(!raw.state().over(), "9 s: before the deadline");
    jump_clock(Duration::from_secs(2)).await;
    RawH2::settle().await;
    assert!(
        raw.state().over(),
        "11 s: half a hello is still waited for: {:?}",
        raw.state()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_valid_hello_then_no_traffic_stays_registered_past_the_deadline() {
    // after the hello the stream is judged by the h2 keep-alive (15 s ping, 20 s timeout), not
    // by the hello deadline: an admitted agent that answers pings but sends nothing stays
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let sid = world.id("s_total");
    let raw = RawH2::connect(ingress.addr(), None).await;
    raw.open_call(&[]).await;
    raw.send_data(&padded_hello_bytes(sid), false).await;
    within("the Welcome", STEP, async {
        while raw.welcome().is_none() {
            RawH2::settle().await;
        }
    })
    .await;
    assert_eq!(
        raw.welcome().expect("welcome").admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    for _ in 0..8 {
        jump_clock(Duration::from_secs(30)).await;
        RawH2::settle().await;
    }
    let state = raw.state();
    assert!(!state.over(), "240 s idle after the hello: {state:?}");
    assert!(
        state.pings >= 4,
        "the keep-alive pings were answered: {state:?}"
    );
    assert!(hub.is_online(sid).await, "still registered");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_every_kind_of_rejected_hello_is_delivered_and_then_closed() {
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    for (label, server) in [
        ("unknown server", Uuid::new_v4()),
        ("identity proof missing", world.id("s_secret")),
        ("bad HMAC", world.id("s_secret")),
        ("not a uuid", Uuid::nil()),
    ] {
        let mut hello = default_hello(server);
        if label == "not a uuid" {
            hello.server_id = "not-a-uuid".to_string();
        }
        if label == "bad HMAC" {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock")
                .as_secs() as i64;
            hello = sign_hello(
                hello,
                "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                "0123456789abcdef0123456789abcdef",
                now,
            );
        }
        let raw = RawH2::connect(ingress.addr(), None).await;
        raw.open_call(&[]).await;
        raw.send_data(
            &super::raw_h2::grpc_message(&prost::Message::encode_to_vec(&hello_message(hello))),
            false,
        )
        .await;
        within("the rejected Welcome", STEP, async {
            while raw.welcome().is_none() {
                RawH2::settle().await;
            }
        })
        .await;
        let welcome = raw.welcome().expect("welcome");
        assert_eq!(
            welcome.admission,
            grpc::AdmissionStatus::Rejected as i32,
            "{label}: {welcome:?}"
        );
        assert!(!raw.state().over(), "{label}: open within the linger");
        jump_clock(Duration::from_secs(4)).await;
        RawH2::settle().await;
        assert!(
            raw.state().over(),
            "{label}: a rejected stream stays open after the linger: {:?}",
            raw.state()
        );
    }
}

// QA170-BLACKBOX-END

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_client_that_never_reads_the_welcome_gives_its_slot_back_after_the_linger() {
    // flow-control stall: the client's INITIAL_WINDOW_SIZE is 0, so the rejected Welcome cannot
    // be written to it. The handler's linger is bounded by the clock, not by the client's reads
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let raw = RawH2::connect(ingress.addr(), Some(0)).await;
    raw.open_call(&[]).await;
    let hello = default_hello(Uuid::new_v4());
    raw.send_data(
        &super::raw_h2::grpc_message(&prost::Message::encode_to_vec(&hello_message(hello))),
        false,
    )
    .await;
    wait_streams(&ingress, 1).await;
    jump_clock(Duration::from_secs(4)).await;
    wait_streams(&ingress, 0).await;
    assert!(
        raw.welcome().is_none(),
        "nothing could be delivered: window 0"
    );
    let stats = ingress.guard().stats();
    assert_eq!(
        stats.rejects_closed_by_linger, 1,
        "closed by the bound: {stats:?}"
    );
    assert_eq!(ingress.guard().tracked_peers(), 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_database_that_does_not_answer_ends_the_admission_at_the_hello_deadline() {
    // the hello arrives at once, the admission asks the database, the database never answers:
    // the stream is ended with the deadline status at 10 s and its slot comes back (before the
    // fix the admission was outside the deadline: the slot was held for as long as the database
    // took)
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let url = world
        .app
        .db
        .as_ref()
        .expect("the world has a database")
        .url()
        .to_string();
    let endpoint = crate::db_fault_harness::FaultyPostgres::forwarding(&url).await;
    let pool = crate::PgPool::new(endpoint.url(), "qa170-admission")
        .await
        .expect("a pool through the fault endpoint");
    let ingress = Ingress::start_on_pool(
        &world.app.state,
        pool,
        IngressOptions::default(),
        Default::default(),
        0,
    )
    .await;
    endpoint.blackhole();
    let raw = RawH2::connect(ingress.addr(), None).await;
    raw.open_call(&[]).await;
    raw.send_data(&padded_hello_bytes(world.id("s_total")), false)
        .await;
    wait_streams(&ingress, 1).await;
    jump_clock(Duration::from_secs(9)).await;
    RawH2::settle().await;
    assert!(!raw.state().over(), "9 s: the admission is still waiting");
    jump_clock(Duration::from_secs(2)).await;
    RawH2::settle().await;
    assert!(
        raw.state().over(),
        "11 s: the admission is held by a database that does not answer: {:?}",
        raw.state()
    );
    wait_streams(&ingress, 0).await;
    assert_eq!(ingress.guard().stats().hello_timeouts, 1);
    assert!(
        !world
            .app
            .state
            .agent_hub
            .is_online(world.id("s_total"))
            .await
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_default_limits_without_a_proxy_count_do_not_let_one_attacker_lock_out_the_agents() {
    // THE KEY RISK. Production today: Traefik in front (every call carries X-Forwarded-For) and
    // TRUSTED_PROXY_COUNT unset. With the DEFAULT limits (32 / 512) an attacker that holds 40
    // silent calls must not use up an allowance that every agent shares
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await; // defaults, count 0
    let mut attacker = Vec::new();
    for _ in 0..40 {
        attacker.push(
            silent_call(
                ingress.channel().await,
                &[("x-forwarded-for", "203.0.113.9")],
            )
            .await,
        );
    }
    wait_streams(&ingress, 40).await;
    assert_eq!(ingress.guard().stats().refused_unauthenticated, 0);
    // an agent behind the same proxy connects and is admitted
    let mut legit = ingress
        .open_stream(
            Some(hello_message(default_hello(world.id("s_total")))),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await
        .expect("an agent behind the proxy is not refused");
    assert_eq!(
        legit.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    // ... and the 40 silent calls are ended at the deadline
    jump_clock(Duration::from_secs(11)).await;
    for call in attacker.iter_mut() {
        assert!(ended(call).await.is_some());
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_with_the_proxy_count_set_the_attacker_is_limited_and_the_agents_are_not() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 32, 512, 1).await;
    let mut attacker = Vec::new();
    for _ in 0..40 {
        attacker.push(
            silent_call(
                ingress.channel().await,
                &[("x-forwarded-for", "203.0.113.9")],
            )
            .await,
        );
    }
    // 32 are held, 8 refused at once (their call ended with RESOURCE_EXHAUSTED)
    wait_streams(&ingress, 32).await;
    let mut over = vec![false; attacker.len()];
    within("the 8 refusals", STEP, async {
        loop {
            let mut refused = 0;
            for (call, over) in attacker.iter_mut().zip(over.iter_mut()) {
                // a call that has ended is not polled again
                if !*over && let Some(status) = ended(call).await {
                    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
                    *over = true;
                }
                refused += usize::from(*over);
            }
            if refused >= 8 {
                assert_eq!(refused, 8);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // the agents behind the same proxy are admitted, an agent of the attacker's address is not
    let mut legit = ingress
        .open_stream(
            Some(hello_message(default_hello(world.id("s_total")))),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await
        .expect("another address is not limited");
    assert_eq!(
        legit.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
    let from_attacker = ingress
        .open_stream(
            Some(hello_message(default_hello(world.id("s_360")))),
            &[("x-forwarded-for", "203.0.113.9")],
        )
        .await;
    assert_eq!(
        from_attacker.err().expect("limited").code(),
        tonic::Code::ResourceExhausted
    );
    // and 10 s later the attacker's slots are back
    jump_clock(Duration::from_secs(11)).await;
    wait_streams(&ingress, 1).await; // only the legitimate agent's admitted stream
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_pinned_without_forwarded_header_and_count_0_all_callers_share_the_tcp_peer() {
    // PINNED RESIDUAL RISK, not a wish: when TRUSTED_PROXY_COUNT is 0 and the calls carry NO
    // X-Forwarded-For (a proxy that does not set one, an L4 balancer that rewrites the source
    // address: Traefik's HTTP router always sets it) the peer is the TCP address, the same for
    // every caller, and 32 silent calls lock the others out for the 10 s of the deadline
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let mut attacker = Vec::new();
    for _ in 0..32 {
        attacker.push(silent_call(ingress.channel().await, &[]).await);
    }
    wait_streams(&ingress, 32).await;
    let legit = ingress
        .open_stream(Some(hello_message(default_hello(world.id("s_total")))), &[])
        .await;
    assert_eq!(
        legit.err().expect("locked out").code(),
        tonic::Code::ResourceExhausted
    );
    jump_clock(Duration::from_secs(11)).await;
    wait_streams(&ingress, 0).await;
    let mut legit = ingress
        .open_stream(Some(hello_message(default_hello(world.id("s_total")))), &[])
        .await
        .expect("after the deadline");
    assert_eq!(
        legit.welcome().await.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_ipv6_clients_of_one_slash_64_share_a_limit_and_a_mapped_ipv4_is_the_ipv4() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 2, 0, 1).await;
    let mut held = Vec::new();
    // two addresses of one /64 and the IPv4-mapped form of an IPv4 address
    for forwarded in [
        "2001:db8:1:2::1",
        "[2001:db8:1:2:ffff::7]:443",
        "::ffff:192.0.2.1",
    ] {
        held.push(silent_call(ingress.channel().await, &[("x-forwarded-for", forwarded)]).await);
    }
    wait_streams(&ingress, 3).await;
    // a third of the same /64 is refused; a different /64 is not; the IPv4 address in its plain
    // form is the same peer as its mapped form (1 held: one more fits, a second does not)
    for (forwarded, refused) in [
        ("2001:db8:1:2:aaaa::1", true),
        ("2001:db8:1:3::1", false),
        ("192.0.2.1", false),
        ("::ffff:192.0.2.1", true),
    ] {
        if refused {
            let answer = within(
                "the refusal",
                STEP,
                OpenStream::start_raw(
                    ingress.channel().await,
                    None,
                    &[("x-forwarded-for", forwarded)],
                ),
            )
            .await;
            assert_eq!(
                answer.err().expect("refused").code(),
                tonic::Code::ResourceExhausted,
                "{forwarded}"
            );
        } else {
            held.push(
                silent_call(ingress.channel().await, &[("x-forwarded-for", forwarded)]).await,
            );
        }
    }
    jump_clock(Duration::from_secs(11)).await;
    wait_streams(&ingress, 0).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn qa_a_thousand_connections_of_every_kind_leave_no_counter_and_no_table_entry() {
    let world = World::create().await;
    let ingress = ingress_with(&world, 64, 64, 0).await;
    let channel = ingress.channel().await;
    let mut done = 0;
    while done < 1000 {
        // 50 at a time, each a different way to leave: client reset before the hello, a hello
        // that is rejected and then dropped, a hello admitted and then dropped
        let mut calls: Vec<Call> = Vec::new();
        let mut rejected = Vec::new();
        let mut agents = Vec::new();
        for n in 0..50 {
            match n % 5 {
                0..=2 => calls.push(silent_call(channel.clone(), &[]).await),
                3 => {
                    let mut hello = default_hello(Uuid::new_v4());
                    hello.agent_version = "probe".to_string();
                    rejected.push(
                        ingress
                            .open_stream(Some(hello_message(hello)), &[])
                            .await
                            .expect("open"),
                    );
                }
                _ => {
                    // one admitted stream per server name, three at most at a time
                    if agents.len() < 3 {
                        let name = ["s_total", "s_360", "s_720"][agents.len()];
                        agents.push(
                            FakeAgent::connect(&ingress, world.id(name), AgentScript::Obliging)
                                .await,
                        );
                    }
                }
            }
            done += 1;
        }
        drop(calls);
        drop(rejected);
        drop(agents);
        wait_streams(&ingress, 0).await;
    }
    let stats = ingress.guard().stats();
    assert_eq!(stats.open_streams, 0, "{stats:?}");
    assert_eq!(stats.unauthenticated_streams, 0, "{stats:?}");
    assert_eq!(
        ingress.guard().tracked_peers(),
        0,
        "the per-peer table is empty"
    );
    assert_eq!(world.app.state.agent_hub.connected_count().await, 0);
}

async fn tls_probe(addr: std::net::SocketAddr) -> &'static str {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    // the first bytes of a TLS 1.2 ClientHello record
    let hello = [
        0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let _ = stream.write_all(&hello).await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(STEP, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 && buf[0] == 0x16 => "a TLS handshake record",
        Ok(_) => {
            "no TLS handshake record (the server closed, reset or answered with HTTP/2 framing)"
        }
        Err(_) => "silence (no TLS handshake record within the bound)",
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn transport_security() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let mut lines: Vec<String> = Vec::new();
    // how the plain listener answers a TLS hello (a close, a reset or HTTP/2 framing,
    // by timing) is not recorded; that it never answers with a TLS record is
    assert_ne!(tls_probe(ingress.addr()).await, "a TLS handshake record");
    assert_ne!(tls_probe(enrollment.addr()).await, "a TLS handshake record");
    lines.push(
        "a TLS ClientHello sent to the ingress port, and to the enrollment port: neither answers with a TLS record (both listeners are plain h2c; the minted certificate is never presented or checked by this code; Traefik in front is assumed to terminate TLS)".to_string(),
    );

    // forwarded-certificate headers a TLS-terminating proxy could add: none is read
    let claimed = world.id("s_360");
    let spiffe = format!("URI=spiffe://vezha/server/{claimed};CN={claimed}");
    let metadata = [
        ("x-forwarded-client-cert", spiffe.as_str()),
        ("x-ssl-client-cert", "-----BEGIN CERTIFICATE-----"),
        ("x-ssl-client-s-dn", "CN=someone-else"),
        ("ssl-client-subject-dn", "CN=someone-else"),
        ("x-client-verify", "SUCCESS"),
    ];
    let (outcome, _) = run_hello(
        &world,
        &ingress,
        default_hello(world.id("s_total")),
        &metadata,
    )
    .await;
    let HelloOutcome::Welcome(w) = outcome else {
        panic!("no welcome")
    };
    assert_eq!(w.admission, grpc::AdmissionStatus::Admitted as i32);
    lines.push(
        "a hello for s_total with client-certificate headers (x-forwarded-client-cert naming ANOTHER server's SPIFFE id, x-ssl-client-cert, x-ssl-client-s-dn, ssl-client-subject-dn, x-client-verify = SUCCESS): admitted as the server the HELLO names; no header is read except x-forwarded-for".to_string(),
    );
    // and the other direction: a header naming the right server cannot save a hello that names an unknown one
    let metadata = [(
        "x-forwarded-client-cert",
        format!("URI=spiffe://vezha/server/{}", world.id("s_total")),
    )];
    let borrowed: Vec<(&str, &str)> = metadata.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (outcome, _) = run_hello(&world, &ingress, default_hello(Uuid::new_v4()), &borrowed).await;
    let HelloOutcome::Welcome(w) = outcome else {
        panic!("no welcome")
    };
    assert_eq!(w.admission, grpc::AdmissionStatus::Rejected as i32);
    lines.push("a hello for an unknown server with a header naming a real server's certificate: rejected as an unknown server (the header is not an identity)".to_string());
    assert!(!hub.is_online(claimed).await);
    lines.push("a client that holds NO certificate, key or secret connects, says a server id and is admitted when the server has no identity secret (handshake_matrix); the certificate MintCert issues authenticates nothing at this service".to_string());
    let text = format!(
        "gRPC transport security of the two services as this code implements it.\n\n{}",
        lines.join("\n\n")
    );
    record("transport_security", &text);
}

// ---------------------------------------------------------------------------
// QA round: time zone, takeover by a guessed reconnect OTP, token expiry,
// connection loss, rejected Welcome, relay duplicates, departed agent
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_database_time_zone_decides_which_licences_count_today() {
    // The ingress compares licence dates with the database's CURRENT_DATE (its session time
    // zone), and the trial licence and the licence-days metric are made from the same date
    // (VEZHA-180: they used the UTC date, so a database whose zone is not UTC disagreed with
    // itself for hours every day). The zone is picked so that its calendar day differs from
    // UTC's right now, whatever the hour of the run is.
    // Near 00:00 and 12:00 UTC the zone chosen from the hour can stop differing from UTC
    // while the world is being created (a second or two): pick again, at most twice.
    let mut attempt = 0;
    let (behind, zone, world, utc_today) = loop {
        let behind = hour_utc(datetime::now()) < 12;
        let zone = if behind { "Etc/GMT+12" } else { "Etc/GMT-14" };
        let world = World::create_in_zone(zone).await;
        let utc_today = datetime::today();
        if world.today != utc_today || attempt >= 2 {
            break (behind, zone, world, utc_today);
        }
        attempt += 1;
    };
    assert_ne!(
        world.today, utc_today,
        "the zone {zone} shows another day than UTC"
    );
    assert_eq!(
        behind,
        world.today < utc_today,
        "the database is behind UTC exactly when the hour is before 12"
    );
    let ingress = Ingress::start(&world.app.state).await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    // a server enrolled NOW gets a trial licence that starts on the DATABASE's date (not the
    // UTC one, which is "tomorrow" for a database behind UTC) and ends 30 days after it
    let server = join_fresh_server(&world, &client, "222222").await;
    let start: Day = world
        .db
        .query_one(
            "SELECT l.start_date FROM licenses l JOIN server_license_assignments a ON a.license_id = l.id WHERE a.server_id = $1",
            &[&server],
        )
        .await
        .expect("the trial licence")
        .get(0);
    assert_eq!(
        start, world.today,
        "the trial licence starts on the database's date ({zone}), not on the UTC date"
    );
    assert_ne!(start, utc_today);
    let w = hello_of(&world, &ingress, server).await;
    assert_eq!(
        w.ingest_mode,
        grpc::IngestMode::Active as i32,
        "a freshly enrolled server is Active under its trial: {w:?}"
    );
    assert!(w.ignore_reasons.is_empty(), "{w:?}");
    assert_eq!(w.effective_license, grpc::LicenseLevel::Total as i32);
    assert_eq!(
        crate::grpc_modes::compute_license_days(world.runtime(), server).await,
        30.0,
        "30 days left on the database's calendar"
    );

    // the day boundary, on the database's calendar: a licence that ends on the database's
    // today is still valid today (0 days left) and over tomorrow
    for (end, expected_mode, expected_days) in [
        ("CURRENT_DATE", grpc::IngestMode::Active, 0.0),
        ("CURRENT_DATE - 1", grpc::IngestMode::Ignore, -1.0),
    ] {
        world.set_trial_end(server, end).await;
        let w = hello_of(&world, &ingress, server).await;
        assert_eq!(
            w.ingest_mode, expected_mode as i32,
            "a licence ending at `{end}` in {zone}: {w:?}"
        );
        if expected_mode == grpc::IngestMode::Ignore {
            assert_eq!(
                w.ignore_reasons,
                [grpc::IgnoreReason::LicenseExpired as i32]
            );
        }
        assert_eq!(
            crate::grpc_modes::compute_license_days(world.runtime(), server).await,
            expected_days,
            "days left of a licence ending at `{end}` in {zone}"
        );
    }
}

/// The database time zones the licence tests run in: UTC, Paris (the zone of the local test
/// Postgres, DST included), the zone that is a whole day behind UTC for the first 12 hours of
/// every UTC day and the one that is a day ahead for the last 14, so at any hour of the day
/// at least one of them shows another calendar day than UTC.
pub(crate) const LICENCE_ZONES: [&str; 4] =
    ["UTC", "Europe/Paris", "Etc/GMT+12", "Pacific/Kiritimati"];

/// A new server of c_main joined with `JoinWithOtp` (which issues its trial licence).
async fn join_fresh_server(world: &World, client: &EnrollmentClient, otp: &str) -> Uuid {
    // a day of validity, not the ten minutes of `FUTURE`: the server compares the expiry with
    // its own clock, so a test run with the application clock moved (libfaketime, see
    // TESTING.md) must still be able to join
    world
        .seed_join_otp("c_main", otp, "NOW() + interval '1 day'")
        .await;
    let joined = client
        .join_with_otp(join_request(world.id("c_main"), otp))
        .await
        .expect("join");
    let server: Uuid = joined.server_id.parse().expect("a server id");
    // These tests are about the licence, and they say hello with the bare id: a server that was
    // only joined (no MintCert, so no secret) and never seen is refused since VEZHA-158, so the
    // row is made a seen legacy one, like the seeded servers (the refusal itself is tested in
    // `a_server_without_a_secret_that_was_never_seen_is_refused_like_a_wrong_proof`)
    world
        .exec(&format!(
            "UPDATE servers SET last_seen_at = TIMESTAMPTZ '2000-01-01' WHERE id = '{server}'"
        ))
        .await;
    server
}

/// What the ingress answers when `server` says hello (it must be admitted).
async fn hello_of(world: &World, ingress: &Ingress, server: Uuid) -> grpc::Welcome {
    let (outcome, _) = run_hello(world, ingress, default_hello(server), &[]).await;
    let HelloOutcome::Welcome(w) = outcome else {
        panic!("no welcome")
    };
    assert_eq!(w.admission, grpc::AdmissionStatus::Admitted as i32, "{w:?}");
    w
}

impl World {
    /// The end date of the trial licence of `server`, as an SQL date expression evaluated by
    /// the database (`CURRENT_DATE + 3`).
    async fn set_trial_end(&self, server: Uuid, end_expression: &str) {
        self.exec(&format!(
            "UPDATE licenses SET end_date = {end_expression} WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
        ))
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_fresh_enrolment_is_active_under_its_trial_in_every_database_time_zone() {
    // VEZHA-180: JoinWithOtp wrote the trial from the UTC date while every check compares with
    // the database's CURRENT_DATE. In each zone: the trial rows hold the DATABASE's dates
    // (start today, end in 30 days, assignment today), the first hello is Active with the Total
    // level and the licence-days metric says 30.
    let mut other_day = Vec::new();
    for zone in LICENCE_ZONES {
        let world = World::create_in_zone(zone).await;
        let ingress = Ingress::start(&world.app.state).await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let server = join_fresh_server(&world, &client, "222222").await;
        let utc_today = datetime::today();
        if world.today != utc_today {
            other_day.push(zone);
        }
        let context = format!(
            "zone {zone}: the database date is {}, the UTC date {}",
            datetime::day_to_string(world.today),
            datetime::day_to_string(utc_today)
        );
        let rows = world
            .db
            .query(
                "SELECT l.start_date = CURRENT_DATE AS starts_today, l.end_date = CURRENT_DATE + 30 AS ends_in_30,
                        a.activates_at = CURRENT_DATE AS assigned_today, l.level, l.duration_months, l.is_active,
                        a.deactivated_at IS NULL AS open
                   FROM server_license_assignments a JOIN licenses l ON l.id = a.license_id WHERE a.server_id = $1",
                &[&server],
            )
            .await
            .expect("the trial licence");
        assert_eq!(rows.len(), 1, "{context}: one licence and one assignment");
        let row = &rows[0];
        assert!(row.get::<_, bool>("starts_today"), "{context}");
        assert!(row.get::<_, bool>("ends_in_30"), "{context}");
        assert!(row.get::<_, bool>("assigned_today"), "{context}");
        assert_eq!(row.get::<_, String>("level"), "Total", "{context}");
        assert_eq!(row.get::<_, i32>("duration_months"), 1, "{context}");
        assert!(row.get::<_, bool>("is_active"), "{context}");
        assert!(row.get::<_, bool>("open"), "{context}");

        let w = hello_of(&world, &ingress, server).await;
        assert_eq!(
            w.ingest_mode,
            grpc::IngestMode::Active as i32,
            "{context}: a freshly enrolled server is Active under its trial: {w:?}"
        );
        assert!(w.ignore_reasons.is_empty(), "{context}: {w:?}");
        assert_eq!(
            w.effective_license,
            grpc::LicenseLevel::Total as i32,
            "{context}"
        );
        assert_eq!(
            crate::grpc_modes::compute_license_days(world.runtime(), server).await,
            30.0,
            "{context}: days until the trial ends"
        );
    }
    assert!(
        !other_day.is_empty(),
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_check_and_the_day_count_agree_at_the_day_boundary_in_every_zone() {
    // VEZHA-180: the policy (`resolve_server_policy`: the hello and the 30 s refresh) and `compute_license_days`
    // (the licence-days metric) must say the same thing about the same row: a licence ending
    // on the database's today is valid with 0 days left, ending yesterday it is over (-1),
    // ending tomorrow it is valid with 1 day left, and one that starts tomorrow does not count
    // yet; in every zone.
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let world = World::create_in_zone(zone).await;
        if world.today != datetime::today() {
            other_day += 1;
        }
        let ingress = Ingress::start(&world.app.state).await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let server = join_fresh_server(&world, &client, "333333").await;
        for (end, active, days) in [
            ("CURRENT_DATE + 1", true, 1.0),
            ("CURRENT_DATE", true, 0.0),
            ("CURRENT_DATE - 1", false, -1.0),
            ("CURRENT_DATE + 30", true, 30.0),
        ] {
            world.set_trial_end(server, end).await;
            let w = hello_of(&world, &ingress, server).await;
            let expected = if active {
                grpc::IngestMode::Active
            } else {
                grpc::IngestMode::Ignore
            };
            assert_eq!(
                w.ingest_mode, expected as i32,
                "zone {zone}: a licence ending at `{end}`: {w:?}"
            );
            assert_eq!(
                w.effective_license != 0,
                active,
                "zone {zone}: `{end}`: {w:?}"
            );
            assert_eq!(
                crate::grpc_modes::compute_license_days(world.runtime(), server).await,
                days,
                "zone {zone}: days left of a licence ending at `{end}`"
            );
        }
        // a licence that starts tomorrow (the database's tomorrow) is not valid today
        world
            .exec(&format!(
                "UPDATE licenses SET start_date = CURRENT_DATE + 1 WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
            ))
            .await;
        let w = hello_of(&world, &ingress, server).await;
        assert_eq!(
            w.ingest_mode,
            grpc::IngestMode::Ignore as i32,
            "zone {zone}: a licence that starts tomorrow: {w:?}"
        );
    }
    // a zone list reduced to UTC would make this test pass vacuously on the unfixed code too
    assert!(
        other_day >= 1,
        "the zones must include one whose calendar day differs from UTC's right now"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_fresh_agent_keeps_its_trial_through_the_policy_refresh_in_zones_a_day_apart_from_utc() {
    // The 30 s refresh (`run_policy_loop`) re-resolves the licence and caches the licence
    // days the hub puts into the agent's telemetry: for a freshly enrolled agent the refresh
    // says Active again and the telemetry carries 30, in a zone behind and in a zone ahead of
    // UTC (VEZHA-180).
    for zone in ["Etc/GMT+12", "Pacific/Kiritimati"] {
        let world = World::create_in_zone(zone).await;
        let ingress = Ingress::start(&world.app.state).await;
        let enrollment = Enrollment::start(&world.app.state).await;
        let client = enrollment.client().await;
        let hub = world.app.state.agent_hub.clone();
        let server = join_fresh_server(&world, &client, "444444").await;
        let mut stream = ingress
            .open_stream(Some(hello_message(default_hello(server))), &[])
            .await
            .expect("open");
        let welcome = stream.welcome().await;
        assert_eq!(
            welcome.ingest_mode,
            grpc::IngestMode::Active as i32,
            "{zone}: {welcome:?}"
        );
        wait_online(&hub, server).await;
        jump_clock(Duration::from_secs(35)).await;
        let policy = within("the policy refresh", STEP, async {
            loop {
                match stream.next(STEP).await {
                    Inbound::Message(grpc::ServerToAgent {
                        payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(policy)),
                    }) => return policy,
                    Inbound::Message(_) => {}
                    other => panic!("expected the policy refresh, got {other:?}"),
                }
            }
        })
        .await;
        assert_eq!(
            policy.ingest_mode,
            grpc::IngestMode::Active as i32,
            "{zone}: the refresh keeps the trial: {policy:?}"
        );
        assert!(policy.ignore_reasons.is_empty(), "{zone}: {policy:?}");
        assert_eq!(policy.effective_license, grpc::LicenseLevel::Total as i32);
        let mut sample = sample_telemetry(server);
        sample.seq = 5;
        stream
            .send(grpc::AgentToServer {
                payload: Some(grpc::agent_to_server::Payload::Telemetry(sample)),
            })
            .await;
        let days = within("telemetry with the licence metric", STEP, async {
            loop {
                if let Some(t) = hub.latest_telemetry(server).await
                    && t.seq == 5
                {
                    return t
                        .metrics
                        .iter()
                        .filter(|m| m.metric_key == "license.days_until_expiry")
                        .map(|m| m.value)
                        .collect::<Vec<_>>();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert_eq!(days, vec![30.0], "{zone}: licence days in the telemetry");
        // and the number is the DATABASE's own count of the days left: with the trial dates
        // and the day count both made from the UTC date a database AHEAD of UTC still says 30
        // here while its calendar says 29, so this is red at every hour on the unfixed code
        let in_database: i32 = world
            .db
            .query_one(
                "SELECT (l.end_date - CURRENT_DATE) FROM licenses l JOIN server_license_assignments a ON a.license_id = l.id WHERE a.server_id = $1",
                &[&server],
            )
            .await
            .expect("the trial licence")
            .get(0);
        assert_eq!(
            days,
            vec![f64::from(in_database)],
            "{zone}: the telemetry's days are the database's count"
        );
    }
}

/// `source` with its comments (`//`, `///`, nested `/* */`) and the contents of its string and
/// character literals blanked out (newlines kept, so line numbers still match), and cut off at
/// the top-level `#[cfg(test)] mod`: what is left is the production code a call can hide in.
///
/// Cuts ONE text at its first `#[cfg(test)] mod`: a scan of the gRPC module tree reads the corpus's per-file
/// production code (`source_corpus::grpc_modes_production_files`), where every file is already cut at its own
/// first test module, and passes each file through here only to blank it (VEZHA-37 G1a).
pub(crate) fn production_code_only(source: &str) -> String {
    let source = source
        .split("\n#[cfg(test)]\nmod ")
        .next()
        .expect("a split has a first part");
    blank_comments_and_literals(source)
}

/// `source` with its comments and the contents of its string and character literals blanked out (newlines kept, so
/// line numbers still match), the whole text, no cut: the half of [`production_code_only`] that the position
/// guard of `source_corpus` also needs on the text AFTER a test module.
pub(crate) fn blank_comments_and_literals(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < chars.len() {
        let (c, next) = (chars[i], chars.get(i + 1).copied());
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < chars.len() && depth > 0 {
                match (chars[i], chars.get(i + 1).copied()) {
                    ('/', Some('*')) => {
                        depth += 1;
                        i += 2;
                    }
                    ('*', Some('/')) => {
                        depth -= 1;
                        i += 2;
                    }
                    (ch, _) => {
                        if ch == '\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                }
            }
        } else if c == 'r'
            && let Some(hashes) = raw_string_hashes(&chars[i + 1..])
        {
            // a raw string `r"..."` / `r#"..."#` (also the tail of `br"..."`): no escapes, ends
            // at a quote followed by as many `#` as opened it; it may hold quotes and a trailing
            // backslash that would end or shift a cooked string
            out.push_str("\"\"");
            i += 1 + hashes + 1;
            while i < chars.len() {
                if chars[i] == '"' && (1..=hashes).all(|k| chars.get(i + k) == Some(&'#')) {
                    i += 1 + hashes;
                    break;
                }
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
        } else if c == '"' {
            out.push_str("\"\"");
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                }
                if chars.get(i) == Some(&'\n') {
                    out.push('\n');
                }
                i += 1;
            }
            i += 1;
        } else if c == '\'' && next == Some('\\') {
            // a character literal with an escape: '\n', '\'', '\u{..}'
            i += 3;
            while i < chars.len() && chars[i] != '\'' {
                i += 1;
            }
            i += 1;
            out.push_str("''");
        } else if c == '\'' && chars.get(i + 2) == Some(&'\'') {
            i += 3;
            out.push_str("''");
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// After an `r`: the number of `#` of a raw string's opening (`r"` is 0, `r#"` is 1), or `None`
/// when what follows is not an opening quote (`r#type` is a raw identifier, `rest` a word).
fn raw_string_hashes(rest: &[char]) -> Option<usize> {
    let hashes = rest.iter().take_while(|c| **c == '#').count();
    (rest.get(hashes) == Some(&'"')).then_some(hashes)
}

/// The identifiers (runs of letters, digits and `_`) of `code`, with their 1-based line.
pub(crate) fn identifiers_with_lines(code: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for (n, line) in code.lines().enumerate() {
        for word in line.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if !word.is_empty() {
                found.push((n + 1, word));
            }
        }
    }
    found
}

#[test]
fn the_pin_of_the_licence_paths_sees_code_and_only_code() {
    // the scanner behind `the_licence_paths_take_their_dates_from_the_database_not_from_the_application_clock`
    // (VEZHA-180 QA): a mention in a comment, a doc comment, a block comment or a string is not
    // a call; a call spaced out or split over lines still is; the test module is not scanned
    let code = production_code_only(
        "/// datetime::today()\n// today()\n/* a /* nested */ today() */\n\
         let s = \"today() \\\" today()\"; let c = '\"'; let d = '\\''; let l: &'static str = \"\";\n\
         let t = crate::datetime::\n    today ();\nlet u = 1; // today()\n\
         let r1 = r#\"today() \"quoted\" today() \"#;\nlet r2 = r\"C:\\ today()\";\n\
         let r3 = br##\"today() \"# today()\n today() \"##; let r4 = r#type;\n\
         let after = today();\n\
         #[cfg(test)]\nmod tests {}\n\n#[cfg(test)]\nmod more { fn f() { today(); } }\n",
    );
    let calls: Vec<usize> = identifiers_with_lines(&code)
        .into_iter()
        .filter(|(_, word)| *word == "today")
        .map(|(line, _)| line)
        .collect();
    assert_eq!(
        calls,
        vec![6, 12],
        "only the spaced-out call and the real call after the raw strings: {code:?}"
    );
    assert!(
        code.contains("crate::datetime::\n    today ();"),
        "{code:?}"
    );
    assert!(
        !code.contains("more"),
        "the test module is cut off: {code:?}"
    );
}

#[test]
fn the_licence_paths_take_their_dates_from_the_database_not_from_the_application_clock() {
    // VEZHA-180: the code that issues the trial licence and counts the days left is
    // production code that runs next to `CURRENT_DATE` checks; one application-clock date in
    // it brings the defect back whenever the database's zone is not UTC. The DB tests above
    // prove the behaviour; this keeps the call out of the two files. What is scanned is the
    // production code of each file (comments and literals blanked out, the test module cut
    // off: `grpc_modes.rs` has an inline one) for the identifiers of the application's clock,
    // so `crate::datetime::today ()`, a `use ... today`, a function pointer and a call split
    // over lines are all found, and a mention in a comment or a string is not.
    // The gRPC module tree is read through the source corpus (VEZHA-37 G1a): `grpc_modes.rs` and every
    // production child module, each already cut at its own first test module, so the code a cut moves
    // out of the root file is scanned where it lands.
    let mut scanned: Vec<(&str, &str)> = crate::source_corpus::grpc_modes_production_files();
    scanned.extend([
        ("alert_eval.rs", include_str!("alert_eval.rs")),
        // the cooldown windows that moved out of alert_eval.rs (VEZHA-34 D3a)
        (
            "alerting.rs",
            include_str!("../../vezha-domain/src/alerting.rs"),
        ),
        // the message judgement and the dimension filter that moved out of alert_eval.rs (VEZHA-34 D3a2)
        (
            "alerting_judge.rs",
            include_str!("../../vezha-domain/src/alerting_judge.rs"),
        ),
        (
            "alerting_filter.rs",
            include_str!("../../vezha-domain/src/alerting_filter.rs"),
        ),
        // the pure licence resolver takes its date as an argument (VEZHA-162)
        (
            "licence_resolver.rs",
            include_str!("../../vezha-domain/src/licence_resolver.rs"),
        ),
        // the policy decision moved there in VEZHA-34 D2 (it takes the database's date in its facts)
        (
            "policy.rs",
            include_str!("../../vezha-domain/src/policy.rs"),
        ),
    ]);
    for (file, source) in scanned {
        for (line, word) in identifiers_with_lines(&production_code_only(source)) {
            assert!(
                !matches!(word, "today" | "tomorrow" | "now_utc"),
                "{file}:{line}: `{word}`: licence dates come from the database (CURRENT_DATE), not from the application's clock"
            );
        }
    }
    let grpc = crate::source_corpus::GRPC_MODES;
    let trial = grpc
        .split("fn redeem_join_otp_sql(")
        .nth(1)
        .and_then(|rest| rest.split("async fn redeem_join_otp(").next())
        .expect("redeem_join_otp_sql");
    let in_code: String = trial
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        in_code.matches("CURRENT_DATE").count(),
        3,
        "the trial's start, end (+ 30) and the assignment's activation use the database's date"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_trial_licence_and_its_assignment_are_written_together_or_not_at_all() {
    // VEZHA-180 (QA), kept through VEZHA-166: the join's licence and its assignment are two
    // inserts of ONE statement (the statement that also spends the code and creates the
    // server), so an assignment that cannot be written takes the licence, the server and the
    // spending of the code with it. The two statements of the first version left an orphan
    // 30-day licence of the owner when the second one failed.
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(
        &world,
        "server_license_assignments",
        "INSERT",
        STATEMENT_ERROR,
    )
    .await;
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the assignment cannot be written");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.licences, before.licences, "no orphan licence");
    assert_eq!(after.assignments, before.assignments);
    assert_eq!(
        after.servers, before.servers,
        "no server without its licence"
    );
    assert_eq!(after.join_otps, 1, "the code is not spent");

    remove_fault(&world, "server_license_assignments").await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the same code joins once the fault is gone");
    let last = probe(&world, main, owner).await;
    assert_eq!(
        (
            last.servers - before.servers,
            last.licences - before.licences,
            last.assignments - before.assignments
        ),
        (1, 1, 1),
        "a server, a licence and its assignment, together"
    );
    assert_eq!(last.join_otps, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_held_reconnect_otp_takes_over_an_enrolled_server_and_locks_the_real_agent_out() {
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let enrolled = enrol(&world, &client, "c_main").await;
    let server = enrolled.server;
    let secret_1 = enrolled.mint.identity_secret_hex.clone();
    let now = || datetime::unix_now();

    // the real agent works with its secret; a bare UUID is refused (a fully enrolled server)
    let real = FakeAgent::connect_as(
        &ingress,
        sign_hello(default_hello(server), &secret_1, NONCE, now()),
        AgentScript::Obliging,
    )
    .await;
    wait_online(&hub, server).await;
    drop(real);
    wait_offline(&hub, server).await;
    let mut bare = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    assert_eq!(
        bare.welcome().await.rejection_message,
        UNIFORM_IDENTITY_REFUSAL
    );

    // the owner has an outstanding reconnect OTP; the attacker knows only the server id
    // and guesses (a window of 41 codes around it stands for the 900 000 possible). Since
    // VEZHA-165 that no longer opens the enrollment: five guesses lock the code and the
    // right one, the last of the window, is refused with the rest.
    // (VEZHA-233: the routes mint 12-character codes now, which a window of 41 cannot
    // stand for; this part of the test is the LEGACY path, a 6-digit code that was minted
    // before the deploy and is still stored, so it is seeded as such. The new format has its
    // own tests in `enrolment_code_tests.rs`.)
    let outstanding: u32 = 654_321;
    world
        .exec(&format!(
            "INSERT INTO server_reconnect_otps (server_id, otp, expires_at) VALUES ('{server}', '{outstanding}', {FUTURE}) \
             ON CONFLICT (server_id) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at, attempts = 0, last_attempt_at = NULL"
        ))
        .await;
    let window_start = outstanding.saturating_sub(20).max(100_000);
    let mut attempts = 0;
    for guess in (window_start..window_start + 41).filter(|guess| *guess != outstanding) {
        attempts += 1;
        let status = client
            .reconnect_with_otp(reconnect_request(server, &guess.to_string()))
            .await
            .expect_err("a wrong guess");
        assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    }
    assert_eq!(attempts, 40);
    let status = client
        .reconnect_with_otp(reconnect_request(server, &outstanding.to_string()))
        .await
        .expect_err("the right code is locked: guessing no longer opens the enrollment");
    assert_eq!(status_text(&status), RECONNECT_REFUSAL);
    // What is NOT limited is a code in the wrong hands (VEZHA-179: the code is not bound to the
    // agent): the owner asks for a new one, the attacker has it (the UI shows it, it was read
    // over a shoulder, it was mailed on) and redeems it before the real agent.
    let held: String = world.http_reconnect_otp("c_main", server).await;
    let bootstrap = client
        .reconnect_with_otp(reconnect_request(server, &held))
        .await
        .expect("a code that is held enrols whoever presents it")
        .bootstrap_token;
    let reminted = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: bootstrap,
            ..Default::default()
        })
        .await
        .expect("the attacker is issued a certificate and a new identity secret");
    assert_ne!(reminted.identity_secret_hex, secret_1);

    // the REAL agent can no longer authenticate; the attacker can
    let mut old = ingress
        .open_stream(
            Some(hello_message(sign_hello(
                default_hello(server),
                &secret_1,
                "ffeeddccbbaa99887766554433221100",
                now(),
            ))),
            &[],
        )
        .await
        .expect("open");
    let welcome = old.welcome().await;
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
    assert_eq!(welcome.rejection_message, UNIFORM_IDENTITY_REFUSAL);
    let attacker = FakeAgent::connect_as(
        &ingress,
        sign_hello(
            default_hello(server),
            &reminted.identity_secret_hex,
            &nonce_of(21),
            now(),
        ),
        AgentScript::Obliging,
    )
    .await;
    wait_online(&hub, server).await;
    assert_eq!(
        attacker.welcome.admission,
        grpc::AdmissionStatus::Admitted as i32
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bootstrap_token_expires_thirty_minutes_after_it_was_issued() {
    // the lifetime is the database clock; `age_bootstrap_tokens` is a cfg(test) seam in
    // `grpc_modes` that moves the stored expiry nearer
    let world = World::create().await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let young = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("join");
    enrollment
        .age_bootstrap_tokens(Duration::from_secs(29 * 60 + 59))
        .await;
    client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: young.bootstrap_token,
            ..Default::default()
        })
        .await
        .expect("a token aged 29 minutes still works");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let old = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("join");
    enrollment
        .age_bootstrap_tokens(Duration::from_secs(30 * 60 + 1))
        .await;
    let status = client
        .mint_cert(grpc::MintCertRequest {
            bootstrap_token: old.bootstrap_token.clone(),
            ..Default::default()
        })
        .await
        .expect_err("a token aged 31 minutes is refused");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert_eq!(status.message(), "[0x000C0004] Invalid bootstrap token");
}

/// Runs `call` while the only connection of its server is killed in the middle of its
/// first query: a table lock holds the query, the backend is terminated, the pool's
/// retry runs a second query that is released by the lock going away.
async fn survive_a_killed_connection<T: Send + 'static>(
    world: &World,
    table: &str,
    query_prefix: &str,
    call: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let locker = connect_postgres(&url, "retry-locker")
        .await
        .expect("a lock connection");
    locker
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE;"
        ))
        .await
        .expect("take the table lock");
    let handle = tokio::spawn(call);
    let waiting = format!(
        "SELECT pid::bigint FROM pg_stat_activity WHERE datname = current_database() \
         AND wait_event_type = 'Lock' AND query LIKE '{query_prefix}%' ORDER BY pid"
    );
    let first: i64 = within("the first attempt to wait on the lock", STEP, async {
        loop {
            let rows = world.db.query(waiting.as_str(), &[]).await.expect("pids");
            if let Some(row) = rows.first() {
                return row.get(0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    world
        .exec(&format!("SELECT pg_terminate_backend({first})"))
        .await;
    within("the retry on a new connection", STEP, async {
        loop {
            let rows = world.db.query(waiting.as_str(), &[]).await.expect("pids");
            if rows.iter().any(|r| r.get::<_, i64>(0) != first) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    locker.batch_execute("COMMIT").await.expect("release");
    within("the call", STEP, handle)
        .await
        .expect("the call task")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_database_connection_lost_in_the_middle_of_a_join_or_reconnect_is_retried_once() {
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let pool = crate::PgPool::new(&url, "retry-pool")
        .await
        .expect("a pool of its own");
    let enrollment = Enrollment::start_with_pool(&world.app.state, pool).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, world.id("owner")).await;
    let result =
        survive_a_killed_connection(&world, "cluster_join_otps", "UPDATE cluster_join_otps", {
            let client = client.clone();
            async move { client.join_with_otp(join_request(main, "222222")).await }
        })
        .await;
    assert!(
        result.is_ok(),
        "the join was retried on a new connection: {result:?}"
    );
    let after = probe(&world, main, world.id("owner")).await;
    assert_eq!(after.servers - before.servers, 1, "exactly one server");

    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    let server = world.id("s_total");
    let result = survive_a_killed_connection(
        &world,
        "server_reconnect_otps",
        "UPDATE server_reconnect_otps",
        {
            let client = client.clone();
            async move {
                client
                    .reconnect_with_otp(reconnect_request(server, "111111"))
                    .await
            }
        },
    )
    .await;
    assert!(result.is_ok(), "the reconnect was retried: {result:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_wrong_guess_whose_connection_dies_is_retried_and_counted_once() {
    // (VEZHA-165) Both Enrollment methods retry once when the database connection dies
    // (`is_transient_closed`). The attempt is taken by ONE statement, so a retry after a
    // statement that never ran counts the request once: the killed statement took no
    // attempt, the retried one takes one. Since VEZHA-231 that is the ONLY retry: it wraps the
    // code check, and nothing after a counted right code is run again (the tests of VEZHA-231
    // below), so a retry never takes a second attempt of a right code.
    let world = World::create().await;
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let pool = crate::PgPool::new(&url, "retry-pool")
        .await
        .expect("a pool of its own");
    let enrollment = Enrollment::start_with_pool(&world.app.state, pool).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let result =
        survive_a_killed_connection(&world, "cluster_join_otps", "UPDATE cluster_join_otps", {
            let client = client.clone();
            async move { client.join_with_otp(join_request(main, "000001")).await }
        })
        .await;
    assert_eq!(
        status_text(&result.expect_err("a wrong code")),
        JOIN_REFUSAL,
        "the retried request is answered like any wrong code"
    );
    assert_eq!(
        world.join_attempts("c_main").await,
        1,
        "one request, one attempt"
    );

    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    let result = survive_a_killed_connection(
        &world,
        "server_reconnect_otps",
        "UPDATE server_reconnect_otps",
        {
            let client = client.clone();
            async move {
                client
                    .reconnect_with_otp(reconnect_request(total, "000001"))
                    .await
            }
        },
    )
    .await;
    assert_eq!(
        status_text(&result.expect_err("a wrong code")),
        RECONNECT_REFUSAL
    );
    assert_eq!(world.reconnect_attempts("s_total").await, 1);
}

// ---------------------------------------------------------------------------
// VEZHA-231: the retry after a closed connection, and nothing else
//
// The enrolment retry used to match ANY database error of the request and run the WHOLE request
// again. A failure after `create_server_record` (the redeem's DELETE refused by a constraint, a
// statement that errors, a connection that dies) therefore validated the same code again and made
// a SECOND server. Now only the code check is run again, and only after a closed or reset
// connection. The faults are planted in the real database: a trigger on the redeem's table that
// counts its firings in a sequence (a sequence is not rolled back with the failed statement, so
// the count is how often the statement ran) and then raises an error or terminates its own
// backend.
// ---------------------------------------------------------------------------

/// What an enrolment call answers when the database fails under it (the fixed text of `db_status`).
const DB_FAILURE: &str = "Internal [0x000C000D] database operation failed";

/// The enrolment server over a pool of its own (the one whose connection a fault may kill).
async fn enrollment_on_its_own_pool(world: &World) -> Enrollment {
    let url = world.app.db.as_ref().unwrap().url().to_string();
    let pool = crate::PgPool::new(&url, "retry-pool")
        .await
        .expect("a pool of its own");
    Enrollment::start_with_pool(&world.app.state, pool).await
}

/// A `BEFORE <event>` trigger named `fault` on `table` that counts its firings in the sequence
/// `fault_fired` and then runs `action` (plpgsql).
async fn plant_fault(world: &World, table: &str, event: &str, action: &str) {
    let returns = if event == "DELETE" { "OLD" } else { "NEW" };
    world
        .exec(&format!(
            "CREATE SEQUENCE IF NOT EXISTS fault_fired; \
             CREATE OR REPLACE FUNCTION fault_trigger() RETURNS trigger LANGUAGE plpgsql AS $f$ \
             BEGIN PERFORM nextval('fault_fired'); {action} RETURN {returns}; END $f$; \
             CREATE TRIGGER fault BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION fault_trigger();"
        ))
        .await;
}

async fn remove_fault(world: &World, table: &str) {
    world.exec(&format!("DROP TRIGGER fault ON {table}")).await;
}

/// How often the planted trigger fired, i.e. how often the statement it sits on ran.
async fn fault_firings(world: &World) -> i64 {
    world
        .count("SELECT (CASE WHEN is_called THEN last_value ELSE 0 END)::bigint FROM fault_fired")
        .await
}

const STATEMENT_ERROR: &str = "RAISE EXCEPTION 'planted statement error';";
/// The backend ends its own session in the middle of the statement (what a database restart or an
/// administrator's `pg_terminate_backend` does); the sleep is interrupted by the termination.
const KILL_THE_CONNECTION: &str =
    "PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(30);";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_error_in_the_redeem_is_one_error_and_no_server() {
    // the redeem is ONE statement (VEZHA-166: it spends the code, creates the server and issues
    // its licence); its DELETE of the code fails with a statement error: the join must answer
    // ONE error, run the statement once (VEZHA-231: a retry used to validate the same code
    // again and create a second server) and, since VEZHA-166, leave NO server and the code
    // unspent (it used to leave the server behind and keep the code)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "DELETE", STATEMENT_ERROR).await;
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the redeem fails");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "NO server, not one or two");
    assert_eq!(
        fault_firings(&world).await,
        1,
        "the DELETE ran once: a statement error is not retried"
    );
    assert_eq!(
        world.join_attempts("c_main").await,
        1,
        "the right code was counted once"
    );
    assert_eq!(after.join_otps, 1, "the code is still stored");
    assert_eq!(after.licences, before.licences, "no trial was issued");
    assert_eq!(after.assignments, before.assignments);

    // the code is in the defined state: unspent and usable once the fault is gone
    remove_fault(&world, "cluster_join_otps").await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the unspent code joins");
    let last = probe(&world, main, owner).await;
    assert_eq!(last.servers - before.servers, 1);
    assert_eq!(last.join_otps, 0, "and is spent now");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_constraint_error_on_the_redeem_is_not_retried_either() {
    // the same, with a real constraint: a row that references the stored code refuses its DELETE
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    world
        .exec(&format!(
            "CREATE TABLE join_otp_hold (cluster_id uuid REFERENCES cluster_join_otps(cluster_id)); \
             INSERT INTO join_otp_hold VALUES ('{main}')"
        ))
        .await;
    // premise: the fault is a constraint error (SQLSTATE 23503), not a lost connection
    let refused = world
        .db
        .execute(
            "DELETE FROM cluster_join_otps WHERE cluster_id = $1",
            &[&main],
        )
        .await
        .expect_err("the foreign key refuses the DELETE");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
    );
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the redeem fails");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(after.licences, before.licences, "no licence");
    assert_eq!(world.join_attempts("c_main").await, 1);
    assert_eq!(after.join_otps, 1, "the code is still stored");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_lost_in_the_redeem_is_not_retried_and_the_pool_recovers() {
    // even a genuinely lost connection is not retried once the redeem has started: the first
    // run may have committed it, and running it again is how VEZHA-231 got a second server. The
    // statement died with its connection, so (VEZHA-166) nothing of the join is left and the
    // code is unspent. The pool still reconnects for the NEXT request.
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "DELETE", KILL_THE_CONNECTION).await;
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the connection dies in the redeem");
    assert_eq!(status_text(&status), DB_FAILURE);
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(after.join_otps, 1, "the code is unspent");
    assert_eq!(fault_firings(&world).await, 1, "the DELETE ran once");

    // the next request (the agent's own retry) gets a new connection and redeems the code
    remove_fault(&world, "cluster_join_otps").await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool reconnected");
    let last = probe(&world, main, owner).await;
    assert_eq!(
        last.servers - before.servers,
        1,
        "the agent's retry is its own request, and the one server"
    );
    assert_eq!(last.join_otps, 0, "the code is consumed now");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_statement_error_in_the_code_check_is_not_retried() {
    // the check is the one step that may run again, and only after a closed connection: a
    // statement error there would fail the same way, so the attempt statement runs ONCE
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "UPDATE", STATEMENT_ERROR).await;
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the check fails");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(fault_firings(&world).await, 1, "the check ran once");
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(
        world.join_attempts("c_main").await,
        0,
        "the statement that failed took no attempt"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_that_dies_again_on_the_retry_is_not_retried_a_second_time() {
    // a closed connection in the check IS retried (the killed-connection tests above), and
    // once: the retry's own failure is the answer
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "UPDATE", KILL_THE_CONNECTION).await;
    let before = probe(&world, main, owner).await;

    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("both runs of the check die");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(
        fault_firings(&world).await,
        2,
        "the check ran twice: the request and its one retry"
    );
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");

    // and the pool is usable afterwards
    remove_fault(&world, "cluster_join_otps").await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool reconnected");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_reconnect_redeem_is_not_retried_and_takes_one_attempt() {
    // the reconnect's redeem is the DELETE of the code, after the right code was counted; its
    // failure is one error and ONE attempt (a retry validated again and took a second one)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    plant_fault(&world, "server_reconnect_otps", "DELETE", STATEMENT_ERROR).await;

    let status = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("the redeem fails");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(fault_firings(&world).await, 1, "the DELETE ran once");
    assert_eq!(
        world.reconnect_attempts("s_total").await,
        1,
        "one request, one attempt"
    );
}

// ---------------------------------------------------------------------------
// VEZHA-231 QA: the same seam, more faults (the attempt counter after a retry, the other writes of
// a join, parallel requests, a lost answer, what the caller can tell)
// ---------------------------------------------------------------------------

/// `KILL_THE_CONNECTION` on the FIRST firing of the trigger only: the run that follows (the
/// retry, on a new connection) goes through.
const KILL_THE_CONNECTION_ONCE: &str = "IF currval('fault_fired') = 1 THEN \
     PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(30); END IF;";

/// Removes the planted fault AND its counter, so that the next fault starts from zero.
async fn clear_fault(world: &World, table: &str) {
    world
        .exec(&format!(
            "DROP TRIGGER fault ON {table}; DROP SEQUENCE fault_fired CASCADE"
        ))
        .await;
}

/// Records the `attempts` a stored code had when it was redeemed (its DELETE), in `redeem_log`:
/// the row is gone afterwards, and this is how a test sees how many attempts one request took.
async fn log_redeemed_attempts(world: &World, table: &str) {
    world
        .exec(&format!(
            "CREATE TABLE IF NOT EXISTS redeem_log (attempts int NOT NULL); TRUNCATE redeem_log; \
             CREATE OR REPLACE FUNCTION redeem_log_trigger() RETURNS trigger LANGUAGE plpgsql AS $f$ \
             BEGIN INSERT INTO redeem_log VALUES (OLD.attempts); RETURN OLD; END $f$; \
             DROP TRIGGER IF EXISTS redeem_log ON {table}; \
             CREATE TRIGGER redeem_log BEFORE DELETE ON {table} \
             FOR EACH ROW EXECUTE FUNCTION redeem_log_trigger();"
        ))
        .await;
}

async fn redeemed_attempts(world: &World) -> Vec<i32> {
    world
        .db
        .query("SELECT attempts FROM redeem_log", &[])
        .await
        .expect("the redeem log")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// A join request with a hostname of its own (to tell the servers of parallel requests apart).
fn join_request_from(cluster: Uuid, otp: &str, hostname: &str) -> grpc::JoinWithOtpRequest {
    grpc::JoinWithOtpRequest {
        hostname: hostname.to_string(),
        ..join_request(cluster, otp)
    }
}

/// How many hostnames of `cluster` that start with `prefix` have more than one server.
async fn duplicated_hosts(world: &World, cluster: Uuid, prefix: &str) -> i64 {
    world
        .count(&format!(
            "SELECT count(*) FROM (SELECT hostname FROM servers WHERE cluster_id = '{cluster}' \
             AND hostname LIKE '{prefix}%' GROUP BY hostname HAVING count(*) > 1) d"
        ))
        .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_right_code_whose_check_lost_its_connection_is_counted_once_for_a_join_and_a_reconnect() {
    // the killed statement took no attempt (it died before it committed), the retry takes one:
    // the code is redeemed with `attempts = 1`, and the check ran exactly twice
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    log_redeemed_attempts(&world, "cluster_join_otps").await;
    plant_fault(
        &world,
        "cluster_join_otps",
        "UPDATE",
        KILL_THE_CONNECTION_ONCE,
    )
    .await;
    let before = probe(&world, main, owner).await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the check is run again on a new connection");
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers - before.servers, 1, "exactly one server");
    assert_eq!(after.join_otps, 0, "the code is consumed");
    assert_eq!(
        fault_firings(&world).await,
        2,
        "the killed run and its one retry"
    );
    assert_eq!(
        redeemed_attempts(&world).await,
        vec![1],
        "one request, one attempt of the right code"
    );
    clear_fault(&world, "cluster_join_otps").await;

    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    log_redeemed_attempts(&world, "server_reconnect_otps").await;
    plant_fault(
        &world,
        "server_reconnect_otps",
        "UPDATE",
        KILL_THE_CONNECTION_ONCE,
    )
    .await;
    client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect("the reconnect's check is run again on a new connection");
    assert_eq!(
        fault_firings(&world).await,
        2,
        "the killed run and its retry"
    );
    assert_eq!(
        redeemed_attempts(&world).await,
        vec![1],
        "one request, one attempt of the right code"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_insert_that_fails_is_one_error_no_server_and_is_never_run_again() {
    // the write of the server record itself: neither a statement error nor a lost connection
    // runs it a second time (a retry would be the second server, or the first one twice)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    let before = probe(&world, main, owner).await;

    plant_fault(&world, "servers", "INSERT", STATEMENT_ERROR).await;
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the insert fails");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(fault_firings(&world).await, 1, "the insert ran once");
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(after.licences, before.licences, "no trial licence");
    assert_eq!(after.join_otps, 1, "the code is still stored");
    assert_eq!(world.join_attempts("c_main").await, 1, "counted once");
    clear_fault(&world, "servers").await;

    plant_fault(&world, "servers", "INSERT", KILL_THE_CONNECTION).await;
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the connection dies in the insert");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(fault_firings(&world).await, 1, "the insert ran once");
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(
        world.join_attempts("c_main").await,
        2,
        "one attempt per request"
    );
    clear_fault(&world, "servers").await;

    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool recovered and the agent's own retry joins");
    let last = probe(&world, main, owner).await;
    assert_eq!(
        last.servers - before.servers,
        1,
        "one server for the whole story"
    );
    assert_eq!(last.join_otps, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_trial_licence_that_fails_fails_the_join_with_nothing_left_and_is_not_run_again() {
    // VEZHA-166 changed this (it was: the trial was issued after the code was consumed, its
    // failure was only logged and the join still answered with a server that had no licence): the
    // licence is part of the ONE statement of the redeem, so its failure fails the join, leaves
    // no server and no code spent, and the statement is not run again (statement error and lost
    // connection alike)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    let before = probe(&world, main, owner).await;
    for (what, action) in [
        ("a statement error", STATEMENT_ERROR),
        ("a lost connection", KILL_THE_CONNECTION),
    ] {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        plant_fault(&world, "licenses", "INSERT", action).await;
        let status = client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err(what);
        assert_eq!(status_text(&status), DB_FAILURE, "{what}");
        assert_eq!(
            fault_firings(&world).await,
            1,
            "{what}: the licence insert ran once"
        );
        let after = probe(&world, main, owner).await;
        assert_eq!(after.servers, before.servers, "{what}: no server");
        assert_eq!(after.licences, before.licences, "{what}: no trial");
        assert_eq!(after.join_otps, 1, "{what}: the code is not spent");
        clear_fault(&world, "licenses").await;
    }

    // and the pool is fine afterwards: the next join gets its server and its trial
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool recovered");
    let last = probe(&world, main, owner).await;
    assert_eq!(last.servers - before.servers, 1);
    assert_eq!(last.licences - before.licences, 1, "this one has its trial");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnect_whose_connection_dies_in_the_redeem_is_not_retried_and_the_pool_recovers() {
    // the lost connection after the counted right code, on the reconnect path (the join's
    // twin is `a_connection_lost_in_the_redeem_is_not_retried_and_the_pool_recovers`)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let total = world.id("s_total");
    world.seed_reconnect_otp("s_total", "111111", FUTURE).await;
    plant_fault(
        &world,
        "server_reconnect_otps",
        "DELETE",
        KILL_THE_CONNECTION,
    )
    .await;

    let status = client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect_err("the connection dies in the redeem");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(fault_firings(&world).await, 1, "the DELETE ran once");
    assert_eq!(
        world.reconnect_attempts("s_total").await,
        1,
        "one request, one attempt (the code is still stored)"
    );

    clear_fault(&world, "server_reconnect_otps").await;
    client
        .reconnect_with_otp(reconnect_request(total, "111111"))
        .await
        .expect("the pool recovered");
    assert_eq!(
        world
            .count(&format!(
                "SELECT count(*) FROM server_reconnect_otps WHERE server_id = '{total}'"
            ))
            .await,
        0,
        "the code is consumed"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_redeems_of_one_code_with_a_failing_redeem_make_no_server() {
    // four requests that all hold the right code and share one connection: each one's redeem
    // fails at the DELETE; none of them is run again (the old retry made eight servers, and
    // before VEZHA-166 each failed request still left its server)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "DELETE", STATEMENT_ERROR).await;
    let before = probe(&world, main, owner).await;
    let racers: Vec<_> = (0..4)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .join_with_otp(join_request_from(main, "222222", &format!("racer-{i}")))
                    .await
            })
        })
        .collect();
    for racer in racers {
        let status = within("a join racer", STEP, racer)
            .await
            .expect("joined")
            .expect_err("the redeem fails");
        assert_eq!(status_text(&status), DB_FAILURE);
    }
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(duplicated_hosts(&world, main, "racer-").await, 0);
    assert_eq!(fault_firings(&world).await, 4, "each DELETE ran once");
    assert_eq!(
        world.join_attempts("c_main").await,
        4,
        "one attempt per request"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn parallel_joins_on_a_connection_that_keeps_dying_never_make_a_second_server_for_a_request()
{
    // every redeem kills the one shared connection, which also fails the statements of the
    // requests that are in flight on it: some are run again (the code check), none of them
    // may leave two servers behind (and since VEZHA-166 a killed redeem leaves none at all)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    plant_fault(&world, "cluster_join_otps", "DELETE", KILL_THE_CONNECTION).await;
    let before = probe(&world, main, owner).await;
    let racers: Vec<_> = (0..3)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .join_with_otp(join_request_from(main, "222222", &format!("dying-{i}")))
                    .await
            })
        })
        .collect();
    for racer in racers {
        // either answer is fine here (a request whose check was retried may even join)
        let _answer = within("a join racer", STEP, racer).await.expect("joined");
    }
    let after = probe(&world, main, owner).await;
    assert_eq!(
        after.servers, before.servers,
        "a redeem that dies with its connection leaves no server"
    );
    assert_eq!(
        duplicated_hosts(&world, main, "dying-").await,
        0,
        "no request made two servers"
    );

    clear_fault(&world, "cluster_join_otps").await;
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool recovered");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_client_cannot_tell_a_lost_connection_from_a_failing_statement() {
    // the class (retried or not) is not visible to the caller: the same code, text, details and
    // metadata whether the database refused a statement or the connection died, in the redeem
    // and in the check (the check's lost connection is retried, and dies again)
    let world = World::create().await;
    let enrollment = enrollment_on_its_own_pool(&world).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let mut answers = Vec::new();
    for (table, event, action) in [
        ("cluster_join_otps", "DELETE", STATEMENT_ERROR),
        ("cluster_join_otps", "DELETE", KILL_THE_CONNECTION),
        ("cluster_join_otps", "UPDATE", STATEMENT_ERROR),
        ("cluster_join_otps", "UPDATE", KILL_THE_CONNECTION),
    ] {
        world.seed_join_otp("c_main", "222222", FUTURE).await;
        plant_fault(&world, table, event, action).await;
        let status = client
            .join_with_otp(join_request(main, "222222"))
            .await
            .expect_err("the database fails");
        assert_eq!(status_text(&status), DB_FAILURE, "{event} {action}");
        clear_fault(&world, table).await;
        answers.push(status);
    }
    for other in &answers[1..] {
        assert!(
            same_refusal(&answers[0], other),
            "{:?} differs from {:?}",
            answers[0],
            other
        );
    }
}

/// A TCP relay in front of the test database that can swallow ONE answer: the answer to the
/// statement whose text contains the armed needle, AFTER the database executed it (the relay
/// forwards the Bind/Execute of the statement and drops the connection instead of relaying what the
/// database answers). That is a connection that dies after the database applied the statement and
/// before the caller heard of it: the case no trigger can plant.
struct LossyRelay {
    url: String,
    armed: Arc<std::sync::Mutex<Option<&'static str>>>,
    swallowed: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl LossyRelay {
    async fn start(database_url: &str) -> LossyRelay {
        let (scheme, rest) = database_url.split_once("://").expect("a postgres:// URL");
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], rest[at..].to_string()),
            None => (rest, String::new()),
        };
        let (userinfo, upstream) = match authority.rfind('@') {
            Some(at) => (&authority[..=at], authority[at + 1..].to_string()),
            None => ("", authority.to_string()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the relay");
        let url = format!(
            "{scheme}://{userinfo}{}{path}",
            listener.local_addr().expect("the relay's address")
        );
        let armed = Arc::new(std::sync::Mutex::new(None));
        let swallowed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn({
            let (armed, swallowed) = (armed.clone(), swallowed.clone());
            async move {
                while let Ok((client, _)) = listener.accept().await {
                    tokio::spawn(Self::relay(
                        client,
                        upstream.clone(),
                        armed.clone(),
                        swallowed.clone(),
                    ));
                }
            }
        });
        LossyRelay {
            url,
            armed,
            swallowed,
            task,
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    /// The answer to the next statement that contains `needle` is lost.
    fn lose_the_answer_to(&self, needle: &'static str) {
        *self.armed.lock().unwrap() = Some(needle);
    }

    /// How many answers were lost so far.
    fn lost_answers(&self) -> usize {
        self.swallowed.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn relay(
        client: tokio::net::TcpStream,
        upstream: String,
        armed: Arc<std::sync::Mutex<Option<&'static str>>>,
        swallowed: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicU8, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
            return;
        };
        let (mut client_read, mut client_write) = client.into_split();
        let (mut server_read, mut server_write) = server.into_split();
        // 0: nothing seen; 1: the text of the armed statement went by (it is being prepared);
        // 2: its Bind/Execute/Sync went by: the next answer of the database is the one to lose
        let phase = Arc::new(AtomicU8::new(0));
        let upstream_task = {
            let phase = phase.clone();
            async move {
                let mut buffer = vec![0_u8; 16384];
                loop {
                    let Ok(read) = client_read.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    let chunk = &buffer[..read];
                    match phase.load(Ordering::SeqCst) {
                        0 => {
                            let mut armed = armed.lock().unwrap();
                            let seen = (*armed).is_some_and(|needle| {
                                chunk
                                    .windows(needle.len())
                                    .any(|window| window == needle.as_bytes())
                            });
                            if seen {
                                *armed = None;
                                phase.store(1, Ordering::SeqCst);
                            }
                        }
                        1 => phase.store(2, Ordering::SeqCst),
                        _ => {}
                    }
                    if server_write.write_all(chunk).await.is_err() {
                        return;
                    }
                }
            }
        };
        let downstream_task = async move {
            let mut buffer = vec![0_u8; 16384];
            loop {
                let Ok(read) = server_read.read(&mut buffer).await else {
                    return;
                };
                if read == 0 {
                    return;
                }
                if phase.load(Ordering::SeqCst) == 2 {
                    swallowed.fetch_add(1, Ordering::SeqCst);
                    return; // both halves are dropped: the connection ends without an answer
                }
                if client_write.write_all(&buffer[..read]).await.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            () = upstream_task => {}
            () = downstream_task => {}
        }
    }
}

impl Drop for LossyRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_attempt_whose_answer_was_lost_after_it_was_applied_is_run_again_once_and_the_join_makes_one_server()
 {
    // the documented limit of the retry: a connection that dies after the database applied the
    // attempt and before the answer cannot be told from one that died before. The check is run
    // again once and takes a second attempt (a wrong code: two guesses for one request; a right
    // code: redeemed at `attempts = 2`), but never makes a second server and never a third attempt
    let world = World::create().await;
    let relay = LossyRelay::start(world.app.db.as_ref().unwrap().url()).await;
    let pool = crate::PgPool::new(relay.url(), "lossy-pool")
        .await
        .expect("a pool through the relay");
    let enrollment = Enrollment::start_with_pool(&world.app.state, pool).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");

    world.seed_join_otp("c_main", "222222", FUTURE).await;
    relay.lose_the_answer_to("UPDATE cluster_join_otps");
    let status = client
        .join_with_otp(join_request(main, "000001"))
        .await
        .expect_err("a wrong code");
    assert_eq!(status_text(&status), JOIN_REFUSAL);
    assert_eq!(relay.lost_answers(), 1, "premise: one answer was lost");
    assert_eq!(
        world.join_attempts("c_main").await,
        2,
        "the lost answer's attempt was applied, the retry took the second"
    );

    world.seed_join_otp("c_main", "222222", FUTURE).await;
    log_redeemed_attempts(&world, "cluster_join_otps").await;
    relay.lose_the_answer_to("UPDATE cluster_join_otps");
    let before = probe(&world, main, owner).await;
    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the check is run again and the join goes through");
    let after = probe(&world, main, owner).await;
    assert_eq!(
        relay.lost_answers(),
        2,
        "premise: the answer was lost again"
    );
    assert_eq!(after.servers - before.servers, 1, "one server");
    assert_eq!(
        redeemed_attempts(&world).await,
        vec![2],
        "redeemed at the second attempt: the lost one and the retry, no third"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_connection_lost_in_the_cluster_lookup_after_the_counted_code_is_one_error_and_no_retry()
{
    // VEZHA-231 TL decision on the QA's minor: the read of the cluster after a COUNTED right code is
    // deliberately not retried either (the retry stays around the code check alone, a rule that is
    // simple to keep and to pin). The connection dies in that lookup (its answer is lost, after the
    // database ran it): ONE error, no server, the code is still stored and was counted once; the
    // agent's own re-run takes its own attempt (redeemed at 2) and makes the one server.
    let world = World::create().await;
    let relay = LossyRelay::start(world.app.db.as_ref().unwrap().url()).await;
    let pool = crate::PgPool::new(relay.url(), "lookup-pool")
        .await
        .expect("a pool through the relay");
    let enrollment = Enrollment::start_with_pool(&world.app.state, pool).await;
    let client = enrollment.client().await;
    let main = world.id("c_main");
    let owner = world.id("owner");
    world.seed_join_otp("c_main", "222222", FUTURE).await;
    log_redeemed_attempts(&world, "cluster_join_otps").await;
    let before = probe(&world, main, owner).await;

    relay.lose_the_answer_to("SELECT name, owner_id FROM clusters");
    let status = client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect_err("the lookup loses its connection");
    assert_eq!(status_text(&status), DB_FAILURE);
    assert_eq!(
        relay.lost_answers(),
        1,
        "premise: the lookup's answer was lost"
    );
    let after = probe(&world, main, owner).await;
    assert_eq!(after.servers, before.servers, "no server");
    assert_eq!(after.join_otps, 1, "the code is still stored");
    assert_eq!(
        world.join_attempts("c_main").await,
        1,
        "the right code was counted once and the request was not run again"
    );

    client
        .join_with_otp(join_request(main, "222222"))
        .await
        .expect("the pool recovered and the agent's own re-run joins");
    let last = probe(&world, main, owner).await;
    assert_eq!(last.servers - before.servers, 1, "one server for the story");
    assert_eq!(last.join_otps, 0, "the code is consumed");
    assert_eq!(
        redeemed_attempts(&world).await,
        vec![2],
        "the re-run is the second attempt of the code"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_rejected_welcome_carries_nothing_but_the_reason() {
    // the rejected hello is for a server that EXISTS, has a pinned IP and a licence
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    for server in [world.id("s_secret_pinned"), Uuid::new_v4()] {
        let mut stream = ingress
            .open_stream(Some(hello_message(default_hello(server))), &[])
            .await
            .expect("open");
        let w = stream.welcome().await;
        assert_eq!(w.admission, grpc::AdmissionStatus::Rejected as i32);
        assert_eq!(
            w.rejection_reason,
            grpc::RejectionReason::InvalidCert as i32
        );
        assert!(!w.rejection_message.is_empty());
        assert_eq!(w.ingest_mode, 0);
        assert!(w.ignore_reasons.is_empty());
        assert_eq!(w.effective_license, 0, "no licence level");
        assert!(w.license_expires_at.is_none(), "no licence expiry");
        assert_eq!(w.ip_mismatch_policy, 0);
        assert!(w.effective_ip.is_empty(), "no effective IP");
        assert!(w.pinned_ip.is_empty(), "no pinned IP");
        assert!(w.metric_config.is_none(), "no metric config");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_nats_relay_is_started_once_per_server_however_often_the_agent_reconnects() {
    let world = World::create().await;
    let nats = crate::nats_stub::NatsStub::start().await;
    nats.respond("barrier.", |_| Some(b"ok".to_vec()));
    let ingress_client = async_nats::connect(nats.url())
        .await
        .expect("ingress NATS client");
    let ingress = Ingress::start_with(
        &world.app.state,
        IngressOptions {
            geoip: None,
            nats: Some(crate::nats_stub::bus_of(&ingress_client)),
            redis: None,
        },
    )
    .await;
    let business = async_nats::connect(nats.url())
        .await
        .expect("business NATS client");
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let id = server.to_string();
    let first = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    drop(first);
    wait_offline(&hub, server).await;
    let second = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    // a round trip through the ingress's own NATS connection: its earlier SUBs were
    // written before this request, and the stub reads a connection in order
    for _ in 0..3 {
        within(
            "a barrier request",
            STEP,
            ingress_client.request("barrier.x", "".into()),
        )
        .await
        .expect("a barrier reply");
    }
    let subscriptions: Vec<String> = nats
        .subscriptions()
        .into_iter()
        .filter(|s| s.contains(&id))
        .collect();
    assert_eq!(
        subscriptions.len(),
        3,
        "one command, one tunnel and one config subscription, not more after a reconnect: {subscriptions:?}"
    );
    let mark = second.mark();
    within(
        "a relayed command",
        STEP,
        business.request(
            format!("vezha.cmd.{server}"),
            r#"{"command_type":10}"#.into(),
        ),
    )
    .await
    .expect("a reply");
    for _ in 0..3 {
        within(
            "a barrier request",
            STEP,
            ingress_client.request("barrier.x", "".into()),
        )
        .await
        .expect("a barrier reply");
    }
    let commands = second
        .received_since(mark)
        .iter()
        .filter(|r| matches!(r, Received::Command { .. }))
        .count();
    assert_eq!(commands, 1, "one request reaches the agent once");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_departed_agent_leaves_no_telemetry_and_no_connection_behind() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_total");
    let mut agent = FakeAgent::connect(&ingress, server, AgentScript::Obliging).await;
    wait_online(&hub, server).await;
    agent.send_telemetry(sample_telemetry(server)).await;
    wait_sample(&hub, server, 7).await;
    agent.disconnect();
    wait_offline(&hub, server).await;
    within(
        "the last sample to be dropped with the connection",
        STEP,
        async {
            while hub.latest_telemetry(server).await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
    assert_eq!(hub.connected_count().await, 0);
}

// ---------------------------------------------------------------------------
// The method inventory guard
// ---------------------------------------------------------------------------

const PROTO_ENROLLMENT: &str = include_str!("../../../../proto/vezha/v1/enrollment.proto");
const PROTO_AGENT_CONTROL: &str = include_str!("../../../../proto/vezha/v1/agent_control.proto");
const THIS_FILE: &str = include_str!("grpc_ingress_tests.rs");

/// `(service, method, tests that cover it)`.
const COVERED_METHODS: &[(&str, &str, &[&str])] = &[
    (
        "Enrollment",
        "JoinWithOtp",
        &[
            "enrollment_join_matrix",
            "the_enrollment_error_messages_tell_an_attacker_nothing_about_which_check_failed",
            "five_wrong_guesses_lock_a_join_and_a_reconnect_code_and_the_right_code_is_then_refused",
            "the_right_code_still_redeems_up_to_the_fifth_attempt_and_is_then_consumed",
            "twenty_four_parallel_wrong_guesses_count_exactly_five_and_the_right_code_stays_locked",
            "an_expired_code_costs_no_attempt_and_an_unknown_subject_counts_nothing_and_creates_no_row",
            "a_new_mint_resets_the_count_and_unlocks_a_locked_cluster_or_server",
            "the_locked_code_is_refused_exactly_like_a_wrong_an_expired_and_an_unknown_one",
            "one_codes_lock_does_not_touch_another_clusters_or_servers_code",
            "a_wrong_guess_whose_connection_dies_is_retried_and_counted_once",
            "a_statement_error_in_the_redeem_is_one_error_and_no_server",
            "a_constraint_error_on_the_redeem_is_not_retried_either",
            "a_connection_lost_in_the_redeem_is_not_retried_and_the_pool_recovers",
            "a_statement_error_in_the_code_check_is_not_retried",
            "a_connection_that_dies_again_on_the_retry_is_not_retried_a_second_time",
            "a_right_code_whose_check_lost_its_connection_is_counted_once_for_a_join_and_a_reconnect",
            "a_server_insert_that_fails_is_one_error_no_server_and_is_never_run_again",
            "a_trial_licence_that_fails_fails_the_join_with_nothing_left_and_is_not_run_again",
            "parallel_redeems_of_one_code_with_a_failing_redeem_make_no_server",
            "parallel_joins_on_a_connection_that_keeps_dying_never_make_a_second_server_for_a_request",
            "a_client_cannot_tell_a_lost_connection_from_a_failing_statement",
            "an_attempt_whose_answer_was_lost_after_it_was_applied_is_run_again_once_and_the_join_makes_one_server",
            "a_connection_lost_in_the_cluster_lookup_after_the_counted_code_is_one_error_and_no_retry",
            "a_customer_gets_one_free_trial_only_whatever_the_joins_and_the_deletions",
            "parallel_first_joins_of_one_customer_mint_exactly_one_trial",
            "the_loser_of_a_trial_race_enrols_without_a_trial_and_never_errors",
            "a_trial_licence_cannot_be_attached_to_a_second_server_while_the_first_holds_it",
            "two_joins_with_one_otp_one_wins_when_their_checks_interleave",
            "every_attempt_a_code_gives_can_race_and_one_wins",
            "eight_concurrent_joins_with_one_otp_create_one_server",
            "a_lost_race_counts_against_its_peer_like_a_used_code",
            "a_code_replaced_or_expired_between_the_check_and_the_redeem_is_not_redeemed",
            "a_failure_after_the_code_is_claimed_leaves_no_server_and_the_code_unspent",
            "the_minted_certificate_verifies_against_the_internal_ca_and_the_rows_are_persisted",
        ],
    ),
    (
        "Enrollment",
        "ReconnectWithOtp",
        &[
            "enrollment_reconnect_matrix",
            "the_enrollment_error_messages_tell_an_attacker_nothing_about_which_check_failed",
            "an_agent_enrols_with_a_web_otp_connects_with_its_secret_and_loses_it_on_a_reconnect",
            "a_failing_reconnect_redeem_is_not_retried_and_takes_one_attempt",
            "a_reconnect_whose_connection_dies_in_the_redeem_is_not_retried_and_the_pool_recovers",
            "a_right_code_whose_check_lost_its_connection_is_counted_once_for_a_join_and_a_reconnect",
        ],
    ),
    (
        "Enrollment",
        "MintCert",
        &[
            "enrollment_mint_matrix",
            "the_minted_certificate_verifies_against_the_internal_ca_and_the_rows_are_persisted",
            "a_bootstrap_token_is_valid_across_replicas_and_restarts",
            "enrollment_mint_renewal_matrix",
        ],
    ),
    (
        "Enrollment",
        "AcknowledgeIdentityRotation",
        &[
            "enrollment_mint_renewal_matrix",
            "an_acknowledged_rotation_retires_the_old_secret_and_the_new_one_authenticates",
        ],
    ),
    (
        "AgentControl",
        "AgentStream",
        &[
            "handshake_matrix",
            "handshake_licence_matrix",
            "handshake_identity_matrix",
            "handshake_geo_matrix",
            "handshake_first_message_matrix",
            "handshake_policy_refresh",
            "a_second_stream_for_one_server_evicts_the_first",
            "telemetry_acceptance",
            "frames_matrix",
            "command_round_trip",
            "tunnel_data",
            "nats_relay",
            "transport_security",
        ],
    ),
];

/// Which side of an rpc streams (VEZHA-183: the guard used to ask `rest.contains("(stream ")`,
/// which is true for a client-streaming AND for a server-streaming method, and for the
/// request alone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RpcShape {
    /// `rpc M(stream Request) ...`
    client_streams: bool,
    /// `rpc M(...) returns (stream Response)`
    server_streams: bool,
}

impl RpcShape {
    const UNARY: RpcShape = RpcShape {
        client_streams: false,
        server_streams: false,
    };
    const BIDIRECTIONAL: RpcShape = RpcShape {
        client_streams: true,
        server_streams: true,
    };
}

/// Whether the parenthesised type of an rpc starts with the keyword `stream` (a type is one
/// name, so `stream` followed by another word is the keyword, never a type called `stream`).
fn type_group_streams(group: &str) -> bool {
    let mut words = group.split_whitespace();
    words.next() == Some("stream") && words.next().is_some()
}

/// The shape of one rpc from the text after `rpc `: `Name(<request>) returns (<response>);`.
/// Panics on a line that does not have both groups, so a proto written in a way this reader does
/// not understand fails the guard instead of being read as unary.
fn rpc_shape(rest: &str) -> RpcShape {
    let group_after = |from: &str| -> String {
        let open = from
            .find('(')
            .unwrap_or_else(|| panic!("no `(` in `rpc {rest}`"));
        let close = from[open..]
            .find(')')
            .unwrap_or_else(|| panic!("no `)` in `rpc {rest}`"))
            + open;
        from[open + 1..close].to_string()
    };
    let request = group_after(rest);
    let after_request = &rest[rest.find(')').expect("the request group is closed") + 1..];
    let returns = after_request
        .find("returns")
        .unwrap_or_else(|| panic!("no `returns` in `rpc {rest}`"));
    let response = group_after(&after_request[returns + "returns".len()..]);
    RpcShape {
        client_streams: type_group_streams(&request),
        server_streams: type_group_streams(&response),
    }
}

/// `(service, rpc name, shape)` read from a proto file.
fn rpcs_of(proto: &str) -> Vec<(String, String, RpcShape)> {
    let mut out = Vec::new();
    let mut service = String::new();
    for line in proto.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("service ") {
            service = rest.trim_end_matches('{').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("rpc ") {
            let name = rest.split('(').next().unwrap().trim().to_string();
            out.push((service.clone(), name, rpc_shape(rest)));
        }
    }
    out
}

/// What the suite is written for: the three Enrollment methods are unary, AgentStream is the one
/// bidirectional stream. A method that changes direction (a unary one made client- or
/// server-streaming, AgentStream made one-sided) is a different protocol for the agent and for
/// the tests that drive it with `raw_unary` and `FakeAgent`. The services this suite does not
/// cover (`live_view.proto`: a server-streaming `Subscribe`) are out of its scope.
fn shape_violations(rpcs: &[(String, String, RpcShape)]) -> Vec<String> {
    rpcs.iter()
        .filter_map(|(service, method, shape)| {
            let expected = if method == "AgentStream" {
                RpcShape::BIDIRECTIONAL
            } else {
                RpcShape::UNARY
            };
            (*shape != expected).then(|| {
                format!("{service}/{method} is {shape:?}, the suite is written for {expected:?}")
            })
        })
        .collect()
}

#[test]
fn every_rpc_of_the_enrollment_and_agent_control_services_is_covered_or_listed() {
    let mut rpcs = rpcs_of(PROTO_ENROLLMENT);
    rpcs.extend(rpcs_of(PROTO_AGENT_CONTROL));
    let names: Vec<String> = rpcs.iter().map(|(s, m, _)| format!("{s}/{m}")).collect();
    assert_eq!(
        names,
        [
            "Enrollment/JoinWithOtp",
            "Enrollment/ReconnectWithOtp",
            "Enrollment/MintCert",
            "Enrollment/AcknowledgeIdentityRotation",
            "AgentControl/AgentStream"
        ],
        "the services changed: cover the new method (and add it to COVERED_METHODS or UNCOVERED_BEHAVIOURS)"
    );
    for (service, method, _) in &rpcs {
        let covered = COVERED_METHODS
            .iter()
            .find(|(s, m, _)| s == service && m == method);
        let listed = UNCOVERED_BEHAVIOURS
            .iter()
            .any(|(what, _)| what.contains(&format!("{service}/{method}")));
        assert!(
            covered.is_some() || listed,
            "{service}/{method} is neither covered by a test nor listed in UNCOVERED_BEHAVIOURS"
        );
        if let Some((_, _, tests)) = covered {
            assert!(!tests.is_empty());
            for test in *tests {
                assert!(
                    THIS_FILE.contains(&format!("async fn {test}(")),
                    "{service}/{method}: the covering test `{test}` does not exist"
                );
            }
        }
    }
    // the inverse: nothing is claimed for a method the protos do not have
    for (service, method, _) in COVERED_METHODS {
        assert!(
            rpcs.iter().any(|(s, m, _)| s == service && m == method),
            "COVERED_METHODS names {service}/{method}, which is not in the protos"
        );
    }
    // only AgentStream streams, and in BOTH directions (VEZHA-183: the direction is read, not
    // just the word `stream`); the three Enrollment methods are unary
    let shapes: Vec<(&str, RpcShape)> = rpcs.iter().map(|r| (r.1.as_str(), r.2)).collect();
    assert_eq!(
        shapes,
        [
            ("JoinWithOtp", RpcShape::UNARY),
            ("ReconnectWithOtp", RpcShape::UNARY),
            ("MintCert", RpcShape::UNARY),
            ("AcknowledgeIdentityRotation", RpcShape::UNARY),
            ("AgentStream", RpcShape::BIDIRECTIONAL),
        ]
    );
    assert_eq!(shape_violations(&rpcs), Vec::<String>::new());
}

#[test]
fn the_stream_direction_of_an_rpc_is_read_from_its_line() {
    let shape = rpc_shape;
    let client_only = RpcShape {
        client_streams: true,
        server_streams: false,
    };
    let server_only = RpcShape {
        client_streams: false,
        server_streams: true,
    };
    assert_eq!(shape("M(Req) returns (Resp);"), RpcShape::UNARY);
    assert_eq!(shape("M(stream Req) returns (Resp);"), client_only);
    assert_eq!(shape("M(Req) returns (stream Resp);"), server_only);
    assert_eq!(
        shape("M(stream Req) returns (stream Resp);"),
        RpcShape::BIDIRECTIONAL
    );
    // spacing and a trailing options block do not matter
    assert_eq!(
        shape("M( stream  Req )returns( stream Resp ){}"),
        RpcShape::BIDIRECTIONAL
    );
    assert_eq!(
        shape("M(Req) returns (Resp) { option x = 1; }"),
        RpcShape::UNARY
    );
    // a type that merely starts with the letters is not the keyword
    assert_eq!(shape("M(streamer.Req) returns (Resp);"), RpcShape::UNARY);
    assert_eq!(shape("M(Req) returns (streams.Resp);"), RpcShape::UNARY);
}

#[test]
#[should_panic(expected = "no `returns`")]
fn an_rpc_line_the_reader_does_not_understand_fails_instead_of_reading_as_unary() {
    rpc_shape("M(stream Req)");
}

#[test]
fn a_planted_change_of_direction_in_the_protos_is_caught_by_the_guard() {
    // The old check (`rest.contains("(stream ")`) said "streaming" for any of these and still
    // passed for the last one: AgentStream made server-only is still "the one that streams".
    let live = || {
        let mut rpcs = rpcs_of(PROTO_ENROLLMENT);
        rpcs.extend(rpcs_of(PROTO_AGENT_CONTROL));
        rpcs
    };
    assert_eq!(
        shape_violations(&live()),
        Vec::<String>::new(),
        "the live protos"
    );
    let planted = |proto: &str, from: &str, to: &str| {
        assert!(
            proto.contains(from),
            "the planted text `{from}` is not in the proto"
        );
        let mut rpcs = rpcs_of(&proto.replace(from, to));
        rpcs.extend(rpcs_of(if proto == PROTO_ENROLLMENT {
            PROTO_AGENT_CONTROL
        } else {
            PROTO_ENROLLMENT
        }));
        shape_violations(&rpcs)
    };
    for (proto, from, to, culprit) in [
        (
            PROTO_ENROLLMENT,
            "rpc MintCert(MintCertRequest)",
            "rpc MintCert(stream MintCertRequest)",
            "Enrollment/MintCert",
        ),
        (
            PROTO_ENROLLMENT,
            "returns (JoinWithOtpResponse)",
            "returns (stream JoinWithOtpResponse)",
            "Enrollment/JoinWithOtp",
        ),
        (
            PROTO_AGENT_CONTROL,
            "returns (stream ServerToAgent)",
            "returns (ServerToAgent)",
            "AgentControl/AgentStream",
        ),
        (
            PROTO_AGENT_CONTROL,
            "rpc AgentStream(stream AgentToServer)",
            "rpc AgentStream(AgentToServer)",
            "AgentControl/AgentStream",
        ),
    ] {
        let violations = planted(proto, from, to);
        assert_eq!(violations.len(), 1, "{from} -> {to}: {violations:?}");
        assert!(
            violations[0].starts_with(culprit),
            "{from} -> {to}: {violations:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn method_inventory() {
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let enrollment = Enrollment::start(&world.app.state).await;
    let mut lines: Vec<String> = Vec::new();
    let mut rpcs = rpcs_of(PROTO_ENROLLMENT);
    rpcs.extend(rpcs_of(PROTO_AGENT_CONTROL));
    let paths: Vec<(&'static str, String)> = rpcs
        .iter()
        .map(|(s, m, _)| {
            let path: &'static str = Box::leak(format!("/vezha.v1.{s}/{m}").into_boxed_str());
            (path, format!("{s}/{m}"))
        })
        .collect();
    for (target, channel) in [
        ("the enrollment server", enrollment.channel().await),
        ("the ingress server", ingress.channel().await),
    ] {
        for (path, name) in &paths {
            let answer = match crate::fake_agent::raw_unary(channel.clone(), path, Vec::new()).await
            {
                Ok(_) => "OK".to_string(),
                Err(status) => format!("{:?} {}", status.code(), status.message()),
            };
            lines.push(format!("{name} on {target}: {answer}"));
        }
        let unknown = crate::fake_agent::raw_unary(
            channel.clone(),
            "/vezha.v1.Enrollment/NoSuchMethod",
            Vec::new(),
        )
        .await
        .expect_err("unknown method");
        let other_service = crate::fake_agent::raw_unary(
            channel.clone(),
            "/grpc.health.v1.Health/Check",
            Vec::new(),
        )
        .await
        .expect_err("no health service");
        let reflection = crate::fake_agent::raw_unary(
            channel.clone(),
            "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
            Vec::new(),
        )
        .await
        .expect_err("no reflection");
        lines.push(format!(
            "an unknown method, the standard health service and server reflection on {target}: {:?} / {:?} / {:?}",
            unknown.code(),
            other_service.code(),
            reflection.code()
        ));
    }
    let text = format!(
        "gRPC method inventory, from proto/vezha/v1/{{enrollment,agent_control}}.proto: every rpc\n\
         is called on both real servers with an empty message. `Unimplemented` = the server does not\n\
         serve it (each service is on its own port); anything else = routed to the handler. AgentStream\n\
         is a bidirectional stream called here with ONE empty message.\n\n{}",
        lines.join("\n")
    );
    record("method_inventory", &text);
    assert!(lines[0].contains("InvalidArgument"), "{}", lines[0]);
}

#[test]
fn the_snapshots_on_disk_are_exactly_the_declared_ones() {
    let mut declared: Vec<String> = SNAPSHOTS.iter().map(|s| (*s).to_string()).collect();
    declared.sort();
    assert_eq!(
        recorded_names(&snapshots_dir(), SUITE),
        declared,
        "a snapshot file without a test (or a test without its file)"
    );
    // LF only, and nothing that looks like a certificate, a key, a port or a host
    for name in SNAPSHOTS {
        let path = snapshots_dir().join(SUITE).join(format!("{name}.snap"));
        let bytes = std::fs::read(&path).expect("a snapshot");
        assert!(!bytes.contains(&b'\r'), "{name} has CR characters");
        let text = String::from_utf8(bytes).expect("UTF-8");
        for forbidden in [
            "BEGIN ",
            "PRIVATE KEY",
            "127.0.0.1:",
            "localhost",
            SECRET_HEX,
        ] {
            assert!(!text.contains(forbidden), "{name} contains `{forbidden}`");
        }
    }
}

#[test]
fn uncovered_and_pinned_entries_are_documented_with_a_reason() {
    for (what, why) in UNCOVERED_BEHAVIOURS.iter().chain(PINNED_QUESTIONABLE) {
        assert!(
            !what.is_empty() && why.len() > 40,
            "`{what}` needs a real reason"
        );
    }
    // every pinned entry names its proof: tests of this file, snapshots, or code reading
    for (proof, text) in PINNED_QUESTIONABLE {
        for part in proof.split(" / ") {
            let part = part.trim();
            assert!(
                part.starts_with("code reading")
                    || SNAPSHOTS.contains(&part)
                    || THIS_FILE.contains(&format!("async fn {part}("))
                    || THIS_FILE.contains(&format!("fn {part}(")),
                "pinned entry proof `{part}` is neither a test, a snapshot nor `code reading`"
            );
        }
        assert!(text.starts_with("SEVERITY "), "{text}");
        assert!(
            text.contains("Proof:"),
            "a pinned entry states its proof level: {text}"
        );
        let id = text
            .strip_suffix(')')
            .and_then(|t| t.rsplit_once("(VEZHA-"))
            .map(|(_, n)| n);
        assert!(
            id.is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())),
            "a pinned entry ends with its tracker id `(VEZHA-nnn)`: {text}"
        );
    }
}

#[test]
fn the_environment_variables_the_welcome_reads_are_unset() {
    for var in ["VEZHA_TOPN_DEFAULT", "VEZHA_PROCESS_ENTRY_LIMIT"] {
        assert!(
            std::env::var(var).unwrap_or_default().trim().is_empty(),
            "{var} changes the metric config in every Welcome the snapshots record: unset it"
        );
    }
}

#[test]
fn the_geoip_builder_produces_a_database_the_reader_accepts() {
    let reader = build_geoip(&geo_entries());
    let lookup = |ip: &str| -> Option<String> {
        let city: maxminddb::geoip2::City =
            reader.lookup(ip.parse().unwrap()).ok()?.decode().ok()??;
        city.country.iso_code.map(str::to_string)
    };
    assert_eq!(lookup("198.51.100.7").as_deref(), Some("DE"));
    assert_eq!(lookup("203.0.113.1").as_deref(), Some("US"));
    assert_eq!(lookup("127.0.0.1").as_deref(), Some("RU"));
    assert_eq!(lookup("100.65.9.9").as_deref(), Some("KP"));
    assert_eq!(lookup("8.8.8.8"), None, "an address with no record");
}

#[cfg(test)]
mod hello_text_db_tests;

// ---------------------------------------------------------------------------
// VEZHA-162: the licence the handshake tells, through the real stream and database
// ---------------------------------------------------------------------------

/// Replaces every licence assignment of the seeded server `server` (owner `owner`) with `lics`.
async fn give_licences(world: &World, server: &str, lics: &[Lic]) {
    let server_id = world.id(server);
    let owner = world.id("owner");
    let root = world.id("root");
    world
        .exec(&format!(
            "DELETE FROM server_license_assignments WHERE server_id = '{server_id}'"
        ))
        .await;
    for lic in lics {
        let (license, assignment) = (Uuid::new_v4(), Uuid::new_v4());
        let deactivated = lic
            .deactivated
            .map(|d| format!("CURRENT_DATE + ({d})"))
            .unwrap_or_else(|| "NULL".to_string());
        world
            .exec(&format!(
                "INSERT INTO licenses (id, customer_id, level, start_date, duration_months, end_date, created_by_user_id, is_active, deleted_at, paused_at)
                   VALUES ('{license}', '{owner}', '{}', CURRENT_DATE + ({}), 1, CURRENT_DATE + ({}), '{root}', {}, {}, {});
                 INSERT INTO server_license_assignments (id, server_id, license_id, activates_at, deactivated_at)
                   VALUES ('{assignment}', '{server_id}', '{license}', CURRENT_DATE + ({}), {deactivated});",
                lic.level,
                lic.start,
                lic.end,
                lic.is_active,
                if lic.deleted { "NOW()" } else { "NULL" },
                if lic.paused { "NOW()" } else { "NULL" },
                lic.activates,
            ))
            .await;
    }
}

/// What a Welcome says about the licence, on one line: the ingest mode, the reasons, the level
/// and the expiry as an offset from the database's today.
fn licence_line(world: &World, welcome: &grpc::Welcome) -> String {
    let expires = match &welcome.license_expires_at {
        None => "none".to_string(),
        Some(ts) => world.day_offset(datetime::test_support::day_of(
            datetime::from_unix(ts.seconds, 0).expect("a timestamp"),
        )),
    };
    format!(
        "ingest={} ignore=[{}] licence={} expires={expires}",
        enum_name::<grpc::IngestMode>(welcome.ingest_mode),
        welcome
            .ignore_reasons
            .iter()
            .map(|r| enum_name::<grpc::IgnoreReason>(*r))
            .collect::<Vec<_>>()
            .join(", "),
        enum_name::<grpc::LicenseLevel>(welcome.effective_license),
    )
}

const UNLICENSED: &str = "ingest=Ignore ignore=[LicenseExpired] licence=Unspecified expires=none";

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_handshake_tells_the_licence_the_resolver_decides() {
    // VEZHA-162: every case gives the server its licence assignments and says hello. A licence
    // an admin paused, one that is not yet active, an unknown level and a lower level that was
    // assigned later must not licence what they did before; the expiry told is the winner's.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let cases: Vec<(&str, Vec<Lic>, &str)> = vec![
        (
            "paused by an admin: not licensed",
            vec![Lic { paused: true, ..OK }],
            UNLICENSED,
        ),
        (
            "paused Total beside a valid 360: the 360",
            vec![
                Lic { paused: true, ..OK },
                Lic {
                    level: "360",
                    end: 12,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=LicenseLevel360 expires=+12d",
        ),
        (
            "activates in 5 days: not yet active",
            vec![Lic { activates: 5, ..OK }],
            UNLICENSED,
        ),
        (
            "activates tomorrow: not yet active",
            vec![Lic { activates: 1, ..OK }],
            UNLICENSED,
        ),
        (
            "activates today: active",
            vec![Lic { activates: 0, ..OK }],
            "ingest=Active ignore=[] licence=Total expires=+30d",
        ),
        (
            "a Total that activates in the future beside a current 720: the 720",
            vec![
                Lic { activates: 5, ..OK },
                Lic {
                    level: "720",
                    end: 20,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=LicenseLevel720 expires=+20d",
        ),
        (
            "Total assigned 100 days ago (ends +10), 360 assigned 10 days ago (ends +50): the Total, with ITS expiry",
            vec![
                Lic {
                    activates: -100,
                    end: 10,
                    ..OK
                },
                Lic {
                    level: "360",
                    activates: -10,
                    end: 50,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=Total expires=+10d",
        ),
        (
            "the same two assigned the other way round: still the Total",
            vec![
                Lic {
                    level: "360",
                    activates: -100,
                    end: 50,
                    ..OK
                },
                Lic {
                    activates: -10,
                    end: 10,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=Total expires=+10d",
        ),
        (
            "360 newest, 720, Total oldest: the Total",
            vec![
                Lic {
                    activates: -90,
                    ..OK
                },
                Lic {
                    level: "720",
                    activates: -40,
                    ..OK
                },
                Lic {
                    level: "360",
                    activates: -1,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=Total expires=+30d",
        ),
        (
            "two 720: the one that ends last, though it was assigned first",
            vec![
                Lic {
                    level: "720",
                    activates: -90,
                    end: 40,
                    ..OK
                },
                Lic {
                    level: "720",
                    activates: -1,
                    end: 10,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=LicenseLevel720 expires=+40d",
        ),
        (
            "an unknown level: not licensed, and no expiry",
            vec![Lic {
                level: "Bogus",
                ..OK
            }],
            UNLICENSED,
        ),
        (
            "the API's `Level360` spelling is the 360 level (QA: it was an unknown level)",
            vec![Lic {
                level: "Level360",
                ..OK
            }],
            "ingest=Active ignore=[] licence=LicenseLevel360 expires=+30d",
        ),
        (
            "the API's `Level720` spelling is the 720 level",
            vec![Lic {
                level: "Level720",
                ..OK
            }],
            "ingest=Active ignore=[] licence=LicenseLevel720 expires=+30d",
        ),
        (
            "`Free` licenses nothing (a known level with no entitlement)",
            vec![Lic {
                level: "Free",
                ..OK
            }],
            UNLICENSED,
        ),
        (
            "an unknown level that ends last beside a 360: the 360, with ITS expiry",
            vec![
                Lic {
                    level: "Bogus",
                    end: 400,
                    activates: -1,
                    ..OK
                },
                Lic {
                    level: "360",
                    end: 5,
                    ..OK
                },
            ],
            "ingest=Active ignore=[] licence=LicenseLevel360 expires=+5d",
        ),
        (
            "paused, expired and not yet active together: not licensed",
            vec![
                Lic { paused: true, ..OK },
                Lic {
                    start: -60,
                    end: -1,
                    ..OK
                },
                Lic { activates: 3, ..OK },
            ],
            UNLICENSED,
        ),
        (
            "ends today: still licensed",
            vec![Lic { end: 0, ..OK }],
            "ingest=Active ignore=[] licence=Total expires=today",
        ),
        (
            "ended yesterday: not licensed",
            vec![Lic {
                start: -60,
                end: -1,
                ..OK
            }],
            UNLICENSED,
        ),
    ];
    // every case runs, and every wrong one is listed
    let mut wrong: Vec<String> = Vec::new();
    for (label, lics, expected) in cases {
        give_licences(&world, "s_nolic", &lics).await;
        let welcome = hello_of(&world, &ingress, world.id("s_nolic")).await;
        let told = licence_line(&world, &welcome);
        if told != expected {
            wrong.push(format!(
                "{label}\n    told:     {told}\n    expected: {expected}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} case(s) told the wrong licence:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_paused_while_the_agent_is_connected_stops_it_at_the_next_policy_refresh() {
    // VEZHA-162: the 30 s refresh resolves the licence with the same function as the hello:
    // an admin pausing the licence of a connected agent turns it Ignore at the next refresh.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_nolic");
    give_licences(&world, "s_nolic", &[OK]).await;
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(
        licence_line(&world, &welcome),
        "ingest=Active ignore=[] licence=Total expires=+30d"
    );
    wait_online(&hub, server).await;
    world
        .exec(&format!(
            "UPDATE licenses SET paused_at = NOW() WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{server}')"
        ))
        .await;
    jump_clock(Duration::from_secs(35)).await;
    let policy = within("the policy refresh", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(grpc::ServerToAgent {
                    payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(policy)),
                }) => return policy,
                Inbound::Message(_) => {}
                other => panic!("expected the policy refresh, got {other:?}"),
            }
        }
    })
    .await;
    assert_eq!(
        policy.ingest_mode,
        grpc::IngestMode::Ignore as i32,
        "{policy:?}"
    );
    assert_eq!(
        policy.ignore_reasons,
        vec![grpc::IgnoreReason::LicenseExpired as i32],
        "{policy:?}"
    );
    assert_eq!(policy.effective_license, 0, "{policy:?}");
    assert!(policy.license_expires_at.is_none(), "{policy:?}");
}

// ---------------------------------------------------------------------------
// VEZHA-162, QA round: the spellings of a level, the day boundary in every zone, 50
// assignments against an independent oracle, a licence that changes while the agent is
// connected, the HTTP gates and metrics that must agree with the handshake
// ---------------------------------------------------------------------------

/// What the handshake must tell for these licences, decided here by a plain loop that shares
/// nothing with the resolver: the rank of a level spelling, the filters, the winner.
fn oracle_line(lics: &[Lic]) -> String {
    let rank = |level: &str| match level {
        "360" | "Level360" => Some(1),
        "720" | "Level720" => Some(2),
        "Total" => Some(3),
        _ => None, // Free entitles to nothing; any other text is unknown
    };
    let mut best: Option<(i32, i32)> = None;
    for l in lics {
        let in_force = l.is_active
            && !l.paused
            && !l.deleted
            && l.deactivated.is_none()
            && l.activates <= 0
            && l.start <= 0
            && l.end >= 0;
        let Some(r) = rank(l.level) else { continue };
        if in_force && best.is_none_or(|b| (r, l.end) > b) {
            best = Some((r, l.end));
        }
    }
    match best {
        None => UNLICENSED.to_string(),
        Some((r, end)) => format!(
            "ingest=Active ignore=[] licence={} expires={}",
            ["", "LicenseLevel360", "LicenseLevel720", "Total"][r as usize],
            match end {
                0 => "today".to_string(),
                n => format!("+{n}d"),
            }
        ),
    }
}

/// The days the licence-days metric must say for `lics`: the nearest end among the licences that
/// licence the server today (a known level that entitles to something), -1 when none.
fn oracle_days(lics: &[Lic]) -> f64 {
    lics.iter()
        .filter(|l| {
            l.is_active
                && !l.paused
                && !l.deleted
                && l.deactivated.is_none()
                && l.activates <= 0
                && l.start <= 0
                && l.end >= 0
                && matches!(l.level, "360" | "720" | "Total" | "Level360" | "Level720")
        })
        .map(|l| f64::from(l.end))
        .fold(None, |best: Option<f64>, d| {
            Some(best.map_or(d, |b| b.min(d)))
        })
        .unwrap_or(-1.0)
}

/// Moves the clock past one 30 s policy refresh and returns the update it sends.
async fn next_policy_update(stream: &mut OpenStream) -> grpc::PolicyUpdate {
    jump_clock(Duration::from_secs(35)).await;
    let mut last = within("the policy refresh", STEP, async {
        loop {
            match stream.next(STEP).await {
                Inbound::Message(grpc::ServerToAgent {
                    payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(policy)),
                }) => return policy,
                Inbound::Message(_) => {}
                other => panic!("expected the policy refresh, got {other:?}"),
            }
        }
    })
    .await;
    // a jump of 35 s against a period of 30 s leaves a tick behind now and then (the interval
    // catches up in a burst): the update of that tick was made right after this change too, but
    // one that was sent before it must not be taken for this change's answer, so read until
    // the stream is quiet and keep the last
    loop {
        match stream.next(Duration::from_millis(300)).await {
            Inbound::Message(grpc::ServerToAgent {
                payload: Some(grpc::server_to_agent::Payload::PolicyUpdate(policy)),
            }) => last = policy,
            Inbound::Message(_) => {}
            Inbound::Silent => return last,
            other => panic!("expected a quiet stream, got {other:?}"),
        }
    }
}

fn policy_line(world: &World, policy: &grpc::PolicyUpdate) -> String {
    licence_line(
        world,
        &grpc::Welcome {
            ingest_mode: policy.ingest_mode,
            ignore_reasons: policy.ignore_reasons.clone(),
            effective_license: policy.effective_license,
            license_expires_at: policy.license_expires_at,
            ..Default::default()
        },
    )
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_licence_boundaries_are_the_databases_calendar_in_every_zone() {
    // VEZHA-162 QA: activates_at (a DATE), start_date, end_date and deactivated_at are all
    // compared with the database's CURRENT_DATE of the statement that read them, so the day a
    // licence begins and ends does not depend on the zone of the database session, and the
    // licence-days metric (the same loader) agrees with the Welcome in every zone.
    let table: Vec<(&str, Lic)> = vec![
        ("activates today", Lic { activates: 0, ..OK }),
        ("activates tomorrow", Lic { activates: 1, ..OK }),
        ("starts today", Lic { start: 0, ..OK }),
        ("starts tomorrow", Lic { start: 1, ..OK }),
        ("ends today", Lic { end: 0, ..OK }),
        (
            "ends yesterday",
            Lic {
                start: -9,
                end: -1,
                ..OK
            },
        ),
        ("ends tomorrow", Lic { end: 1, ..OK }),
        (
            "deactivated today",
            Lic {
                deactivated: Some(0),
                ..OK
            },
        ),
        (
            "deactivated yesterday",
            Lic {
                deactivated: Some(-1),
                ..OK
            },
        ),
        (
            // VEZHA-162 gap (3): `deactivated_at` is a date but ANY value deactivates, a future
            // one included (as before the change): recorded here, an owner decision
            "deactivated_at set to a FUTURE date still deactivates",
            Lic {
                deactivated: Some(5),
                ..OK
            },
        ),
        (
            "Level720 ends today",
            Lic {
                level: "Level720",
                end: 0,
                ..OK
            },
        ),
    ];
    let mut other_day = 0;
    for zone in LICENCE_ZONES {
        let world = World::create_in_zone(zone).await;
        if world.today != datetime::today() {
            other_day += 1;
        }
        let ingress = Ingress::start(&world.app.state).await;
        let mut wrong = Vec::new();
        for (label, lic) in &table {
            give_licences(&world, "s_nolic", &[*lic]).await;
            let welcome = hello_of(&world, &ingress, world.id("s_nolic")).await;
            let told = licence_line(&world, &welcome);
            let expected = oracle_line(&[*lic]);
            if told != expected {
                wrong.push(format!("{label}: told {told}, expected {expected}"));
            }
            let days =
                crate::grpc_modes::compute_license_days(world.runtime(), world.id("s_nolic")).await;
            if days != oracle_days(&[*lic]) {
                wrong.push(format!(
                    "{label}: the metric says {days}, expected {}",
                    oracle_days(&[*lic])
                ));
            }
        }
        assert!(wrong.is_empty(), "zone {zone}:\n  {}", wrong.join("\n  "));
    }
    assert!(other_day > 0, "a zone with another calendar day than UTC");
}

/// A deterministic pseudo-random sequence (xorshift), so a failing seed reproduces.
struct Rng(u64);
impl Rng {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn fifty_assignments_of_mixed_levels_and_dates_are_resolved_like_the_oracle() {
    // VEZHA-162 QA: 50 assignments per server of every level spelling, date and flag combination,
    // through the real stream, against `oracle_line` (a loop that shares no code with the
    // resolver); the metric must say the winner's days. Two zones, six seeds each.
    const LEVELS: [&str; 8] = [
        "360", "720", "Total", "Level360", "Level720", "Free", "Bogus", "360",
    ];
    for zone in ["UTC", "Pacific/Kiritimati"] {
        let world = World::create_in_zone(zone).await;
        let ingress = Ingress::start(&world.app.state).await;
        let mut licensed = 0;
        for seed in 1..=6u64 {
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (seed * 7919));
            let lics: Vec<Lic> = (0..50)
                .map(|_| {
                    let start = rng.next(81) as i32 - 60;
                    Lic {
                        level: LEVELS[rng.next(8) as usize],
                        start,
                        end: start + rng.next(90) as i32 - 5,
                        is_active: rng.next(8) != 0,
                        deleted: rng.next(10) == 0,
                        paused: rng.next(6) == 0,
                        activates: start + rng.next(30) as i32 - 5,
                        deactivated: (rng.next(6) == 0).then(|| rng.next(20) as i32 - 10),
                    }
                })
                .collect();
            give_licences(&world, "s_nolic", &lics).await;
            let started = std::time::Instant::now();
            let welcome = hello_of(&world, &ingress, world.id("s_nolic")).await;
            let elapsed = started.elapsed();
            let told = licence_line(&world, &welcome);
            let expected = oracle_line(&lics);
            assert_eq!(told, expected, "zone {zone} seed {seed}");
            assert_eq!(
                crate::grpc_modes::compute_license_days(world.runtime(), world.id("s_nolic")).await,
                oracle_days(&lics),
                "the metric, zone {zone} seed {seed}"
            );
            // one statement, not one per assignment: a whole hello with 50 rows stays quick
            assert!(
                elapsed < Duration::from_secs(5),
                "a hello with 50 assignments took {elapsed:?}"
            );
            if expected != UNLICENSED {
                licensed += 1;
            }
        }
        assert!(
            licensed >= 2,
            "the seeds must include licensed and unlicensed outcomes ({licensed} of 6)"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn two_owners_two_servers_each_get_their_own_licence() {
    // VEZHA-162 QA: the resolver is per server. A paused Total on one owner's server does not
    // touch the other owner's server, and a licence that belongs to ANOTHER customer but is
    // assigned to a server (a platform admin can do that) licenses it.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    give_licences(&world, "s_nolic", &[Lic { paused: true, ..OK }]).await;
    give_licences(
        &world,
        "s_geo2",
        &[Lic {
            level: "720",
            end: 7,
            ..OK
        }],
    )
    .await;
    // s_geo2's licence belongs to owner_ignore, a third customer
    world
        .exec(&format!(
            "UPDATE licenses SET customer_id = '{}' WHERE id IN (SELECT license_id FROM server_license_assignments WHERE server_id = '{}')",
            world.id("owner_ignore"),
            world.id("s_geo2")
        ))
        .await;
    let a = licence_line(
        &world,
        &hello_of(&world, &ingress, world.id("s_nolic")).await,
    );
    let b = licence_line(
        &world,
        &hello_of(&world, &ingress, world.id("s_geo2")).await,
    );
    let c = licence_line(&world, &hello_of(&world, &ingress, world.id("s_360")).await);
    assert_eq!(a, UNLICENSED, "the paused one");
    assert_eq!(
        b, "ingest=Active ignore=[] licence=LicenseLevel720 expires=+7d",
        "another customer's licence assigned here"
    );
    assert_eq!(
        c, "ingest=Active ignore=[] licence=LicenseLevel360 expires=+30d",
        "an untouched server"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_licence_that_expires_pauses_or_returns_while_connected_is_followed_at_each_refresh() {
    // VEZHA-162 QA: on ONE stream that stays open, the 30 s refresh follows the licence both
    // ways: it expires (Ignore), is extended (Active again: the agent reads only the ingest
    // mode of the update, so it resumes telemetry on that very message), is paused and unpaused,
    // activates later. The licence-days the hub holds for the live view follows too. The clock
    // that drives the refresh is the paused tokio clock; the licence dates are the database's.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_nolic");
    give_licences(&world, "s_nolic", &[OK]).await;
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(
        licence_line(&world, &welcome),
        "ingest=Active ignore=[] licence=Total expires=+30d"
    );
    wait_online(&hub, server).await;
    let licence_sql =
        format!("SELECT license_id FROM server_license_assignments WHERE server_id = '{server}'");
    let steps: Vec<(&str, String, &str, f64)> = vec![
        (
            "the licence ends yesterday",
            format!(
                "UPDATE licenses SET start_date = CURRENT_DATE - 40, end_date = CURRENT_DATE - 1 WHERE id IN ({licence_sql})"
            ),
            UNLICENSED,
            -1.0,
        ),
        (
            "it is extended by five days: the same stream is Active again",
            format!("UPDATE licenses SET end_date = CURRENT_DATE + 5 WHERE id IN ({licence_sql})"),
            "ingest=Active ignore=[] licence=Total expires=+5d",
            5.0,
        ),
        (
            "an admin pauses it",
            format!("UPDATE licenses SET paused_at = NOW() WHERE id IN ({licence_sql})"),
            UNLICENSED,
            -1.0,
        ),
        (
            "an admin unpauses it",
            format!("UPDATE licenses SET paused_at = NULL WHERE id IN ({licence_sql})"),
            "ingest=Active ignore=[] licence=Total expires=+5d",
            5.0,
        ),
        (
            "its assignment is moved to tomorrow",
            format!(
                "UPDATE server_license_assignments SET activates_at = CURRENT_DATE + 1 WHERE server_id = '{server}'"
            ),
            UNLICENSED,
            -1.0,
        ),
        (
            "its assignment activates today",
            format!(
                "UPDATE server_license_assignments SET activates_at = CURRENT_DATE WHERE server_id = '{server}'"
            ),
            "ingest=Active ignore=[] licence=Total expires=+5d",
            5.0,
        ),
        (
            "it is cancelled (is_active = false)",
            format!("UPDATE licenses SET is_active = false WHERE id IN ({licence_sql})"),
            UNLICENSED,
            -1.0,
        ),
    ];
    for (label, sql, expected, days) in steps {
        world.exec(&sql).await;
        let policy = next_policy_update(&mut stream).await;
        assert_eq!(policy_line(&world, &policy), expected, "{label}");
        assert_eq!(
            hub.get_license_days(server).await,
            Some(days),
            "the live view's licence days: {label}"
        );
        assert!(hub.is_online(server).await, "{label}: the stream stays up");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_server_with_no_licence_is_told_ignore_and_later_recovers_on_the_same_stream() {
    // VEZHA-162 QA (the open question of the ticket, and the agent's side): an unlicensed server
    // is told the existing unlicensed state (Ignore / LicenseExpired, no level, no expiry); the
    // agent (agent/src/grpc/stream.rs) reads only `ingest_mode`, stops telemetry on Ignore and
    // goes back to it on the next PolicyUpdate that says Active; the server sends one every 30 s
    // whatever changed, so a licence attached later is picked up without a reconnect.
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let hub = world.app.state.agent_hub.clone();
    let server = world.id("s_nolic");
    give_licences(&world, "s_nolic", &[]).await;
    let mut stream = ingress
        .open_stream(Some(hello_message(default_hello(server))), &[])
        .await
        .expect("open");
    let welcome = stream.welcome().await;
    assert_eq!(licence_line(&world, &welcome), UNLICENSED);
    wait_online(&hub, server).await;
    let idle = next_policy_update(&mut stream).await;
    assert_eq!(policy_line(&world, &idle), UNLICENSED, "still nothing");
    give_licences(
        &world,
        "s_nolic",
        &[Lic {
            level: "Level720",
            ..OK
        }],
    )
    .await;
    let attached = next_policy_update(&mut stream).await;
    assert_eq!(
        policy_line(&world, &attached),
        "ingest=Active ignore=[] licence=LicenseLevel720 expires=+30d",
        "a licence attached while connected licenses the agent at the next refresh"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_unknown_level_is_warned_about_once_per_owner_and_the_text_is_never_logged() {
    // VEZHA-162 QA: one warning per owner (ids and a count), however many hellos and refreshes
    // repeat it, one more for another owner, and the level text itself never reaches the log.
    let log = crate::enrolment_otp_tests::capture_warnings();
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let secret_level: &'static str = "Zq9-NotALevel-7f3a";
    for server in ["s_nolic", "s_geo2"] {
        give_licences(
            &world,
            server,
            &[Lic {
                level: secret_level,
                ..OK
            }],
        )
        .await;
    }
    for _ in 0..3 {
        for server in ["s_nolic", "s_geo2"] {
            let welcome = hello_of(&world, &ingress, world.id(server)).await;
            assert_eq!(licence_line(&world, &welcome), UNLICENSED);
        }
    }
    let lines_of = |owner: &str| -> Vec<String> {
        let owner = world.id(owner).to_string();
        log.text()
            .lines()
            .filter(|l| l.contains(&owner) && l.contains("licence assignment with a level"))
            .map(str::to_string)
            .collect()
    };
    // s_nolic belongs to `owner` (c_main), s_geo2 to `owner_geo2`
    assert_eq!(lines_of("owner").len(), 1, "{:?}", lines_of("owner"));
    assert_eq!(
        lines_of("owner_geo2").len(),
        1,
        "{:?}",
        lines_of("owner_geo2")
    );
    assert!(
        !log.text().contains(secret_level),
        "the level text must never be logged"
    );
    assert!(
        lines_of("owner")[0].contains("unknown=1"),
        "a count is logged"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_total_gate_the_shown_level_and_the_metric_follow_the_handshake_resolver() {
    // VEZHA-162 QA: the HTTP side had its own copies of the old rules (the level shown in the
    // server list and detail, and the gate `require_total_license` of the forensics routes: a
    // PAUSED Total still passed it; an assignment not yet active passed it; the newest row won
    // whatever its level; `Level720` was shown with the spelling the UI does not compare). Now
    // they take the licence from the loader the handshake uses. Per case: the level shown, does
    // the Total gate pass, the licence-days metric.
    let world = World::create().await;
    let server = world.id("s_nolic");
    let cases: Vec<(&str, Vec<Lic>, Option<&str>, bool)> = vec![
        ("a valid Total", vec![OK], Some("Total"), true),
        (
            "a paused Total (the gate let it through before)",
            vec![Lic { paused: true, ..OK }],
            None,
            false,
        ),
        (
            "a Total that activates in 5 days (the gate let it through before)",
            vec![Lic { activates: 5, ..OK }],
            None,
            false,
        ),
        (
            "an old Total and a newer 360 (the newest row won before: 360, gate closed)",
            vec![
                Lic {
                    activates: -100,
                    ..OK
                },
                Lic {
                    level: "360",
                    activates: -10,
                    ..OK
                },
            ],
            Some("Total"),
            true,
        ),
        (
            "Level720 is shown as 720, the spelling the UI compares (BUG-002)",
            vec![Lic {
                level: "Level720",
                ..OK
            }],
            Some("720"),
            false,
        ),
        (
            "Level360 is shown as 360",
            vec![Lic {
                level: "Level360",
                ..OK
            }],
            Some("360"),
            false,
        ),
        (
            "an unknown level is shown as nothing (it was shown as typed)",
            vec![Lic {
                level: "Bogus",
                ..OK
            }],
            None,
            false,
        ),
        (
            "Free is shown as nothing",
            vec![Lic {
                level: "Free",
                ..OK
            }],
            None,
            false,
        ),
        (
            "a Total that ends today still passes",
            vec![Lic { end: 0, ..OK }],
            Some("Total"),
            true,
        ),
        (
            "an expired Total does not",
            vec![Lic {
                start: -9,
                end: -1,
                ..OK
            }],
            None,
            false,
        ),
        (
            "a deleted Total does not",
            vec![Lic {
                deleted: true,
                ..OK
            }],
            None,
            false,
        ),
        (
            "a cancelled Total does not",
            vec![Lic {
                is_active: false,
                ..OK
            }],
            None,
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for (label, lics, shown, gate_passes) in cases {
        give_licences(&world, "s_nolic", &lics).await;
        let level = crate::licence_level_through_port(&world.app.state, server)
            .await
            .expect("the lookup works");
        let gate = crate::require_total_license(&world.app.state, server).await;
        if level.as_deref() != shown {
            wrong.push(format!("{label}: shown {level:?}, expected {shown:?}"));
        }
        if gate.is_ok() != gate_passes {
            wrong.push(format!(
                "{label}: the Total gate {}, expected {}",
                if gate.is_ok() { "passed" } else { "refused" },
                if gate_passes { "pass" } else { "refuse" }
            ));
        }
        let days = crate::grpc_modes::compute_license_days(world.runtime(), server).await;
        if days != oracle_days(&lics) {
            wrong.push(format!(
                "{label}: the metric says {days}, expected {}",
                oracle_days(&lics)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_metric_counts_only_licences_that_licence_the_server() {
    // VEZHA-162 QA: `compute_license_days` and the alert evaluator's `license.days_until_expiry`
    // took MIN(end_date) over every open licence: a paused, a not-yet-active or an unknown-level
    // licence counted. They still count to the NEAREST end (an existing, pinned meaning: whether
    // it should be the winner's, as in the Welcome, is an owner decision) but only among the
    // licences that licence the server today.
    let world = World::create().await;
    let server = world.id("s_nolic");
    let cases: Vec<(&str, Vec<Lic>, f64)> = vec![
        ("paused only", vec![Lic { paused: true, ..OK }], -1.0),
        (
            "unknown level only",
            vec![Lic {
                level: "Bogus",
                ..OK
            }],
            -1.0,
        ),
        ("not yet active", vec![Lic { activates: 5, ..OK }], -1.0),
        (
            "Total ends in 40 days, a 360 in 5: the nearest end, 5 (unchanged)",
            vec![
                Lic { end: 40, ..OK },
                Lic {
                    level: "360",
                    end: 5,
                    ..OK
                },
            ],
            5.0,
        ),
        (
            "a paused Total ends in 3 days, a 360 in 12: 12",
            vec![
                Lic {
                    paused: true,
                    end: 3,
                    ..OK
                },
                Lic {
                    level: "360",
                    end: 12,
                    ..OK
                },
            ],
            12.0,
        ),
        (
            "an unknown level ends in 2 days beside a Level720 ending in 9: 9",
            vec![
                Lic {
                    level: "Bogus",
                    end: 2,
                    ..OK
                },
                Lic {
                    level: "Level720",
                    end: 9,
                    ..OK
                },
            ],
            9.0,
        ),
        ("no assignment", vec![], -1.0),
    ];
    for (label, lics, expected) in cases {
        give_licences(&world, "s_nolic", &lics).await;
        assert_eq!(
            crate::grpc_modes::compute_license_days(world.runtime(), server).await,
            expected,
            "{label}"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_recorded_hello_frame_gets_the_recorded_welcome_frame_from_the_real_server() {
    // VEZHA-192: the bytes of the first message of a deployed agent, recorded before the tonic /
    // prost bump (`proto/conformance/agent_hello.frame.hex`), are written to the socket by hand (no
    // tonic client in between); the server must answer with exactly the frame recorded from the
    // old build. The server id of the fixture is in no cluster, so the answer is the uniform
    // refusal Welcome (it holds no date and no random value, so its bytes are fixed).
    use super::raw_h2::RawH2;
    let world = World::create().await;
    let ingress = Ingress::start(&world.app.state).await;
    let raw = RawH2::connect(ingress.addr(), None).await;
    raw.open_call(&[]).await;
    raw.send_data(
        &crate::wire_compat_tests::recorded_frame("agent_hello"),
        true,
    )
    .await;
    for _ in 0..200 {
        RawH2::settle().await;
        if raw.state().over() {
            break;
        }
    }
    let state = raw.state();
    assert!(state.ended, "the call ended: {state:?}");
    assert!(state.rst.is_none(), "{state:?}");
    crate::wire_compat_tests::same_as_recorded(
        "server_welcome_to_unknown_server_wire",
        &state.data,
    );
    let welcome = raw.welcome().expect("a Welcome on the wire");
    assert_eq!(welcome.admission, grpc::AdmissionStatus::Rejected as i32);
}
