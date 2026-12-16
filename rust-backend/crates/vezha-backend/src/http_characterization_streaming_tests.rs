//! HTTP characterization suite 5: server operations that talk to the agent or
//! stream - WebSocket tunnels, Server-Sent Events, services, docker, and the
//! platform-admin dashboard socket (VEZHA-48).
//!
//! Pins what the router answers TODAY for the routes the earlier suites could not
//! reach: they need an agent connected to the hub, a real WebSocket upgrade or a
//! streamed body. Nothing here says the behaviour is right: what looks wrong is
//! left alone and listed in [`PINNED_QUESTIONABLE`]. The case DSL and the
//! guards are `characterization`; the real-socket tier is `socket_harness`; the
//! agent is `fake_agent`; the database world is the cluster fixture of suite 2
//! (`cluster_fixture`) plus a metrics stand-in with three hours of samples.
//!
//! # Scope (the in-scope predicate is [`in_scope`]; 12 routes)
//!
//! * `GET .../servers/{id}/live-telemetry` (SSE) and
//!   `.../historical-metrics-stream` (SSE)
//! * `GET .../servers/{id}/services`, `POST .../services/{name}/{action}`
//! * `GET .../docker/containers`, `POST .../containers/{id}/{action}`,
//!   `GET .../containers/{id}/logs`, `POST .../docker/images/prune`
//! * the three tunnels, WebSockets: `GET .../docker/containers/{id}/exec`,
//!   `GET .../servers/{id}/terminal`, `GET .../servers/{id}/vnc`
//! * `GET /api/platform-admin/dashboard` (WebSocket)
//!
//! The server routes that suite 2 already owns (get / update / delete / pause /
//! upgrade / reconnect-otp / license-assignments / license-log / metrics-range /
//! historical-metrics) and the forensic / integrity proxies (suite 4) stay where
//! they are: only what `DEFERRED_GROUPS` held moved here. Metrics-range and
//! historical-metrics, which depend on TimescaleDB, are recorded in suite 2
//! against the plain-Postgres stand-in; the gap is listed in its
//! `UNCOVERED_BEHAVIOURS` and again here for the stream (VEZHA-31).
//!
//! # The execution modes (see `characterization::Transport`)
//!
//! * `InProcess` (suites 1-4): `Router::oneshot`. Used here for every route that
//!   answers with plain JSON, so the 401 / 403 / 404 of a stream or a tunnel is
//!   recorded the same way as elsewhere.
//! * `Socket`, `Sse`, `WebSocket`: the SAME router served by `axum::serve` on a
//!   loopback port; a WebSocket case records the handshake (a refused one is the
//!   HTTP answer it is), the frames the client read, whether the server kept the
//!   socket open (proved by a ping, never by a sleep) and the server's side of a
//!   client close; an SSE case records the events it read.
//! * `Env::Agent(script)`: the agent of server web-01 is connected THROUGH THE
//!   REAL INGRESS gRPC SERVER (hello / welcome, commands answered by the script,
//!   tunnel bytes and telemetry both ways) and the snapshot lists the commands
//!   and tunnel bytes the agent received.
//!
//! The byte-level behaviour of the tunnels (what is relayed unchanged in which
//! direction, who closes what) and the stream timings are dedicated tests below
//! (`tunnel_*`, `sse_*`), not snapshots.

use axum::http::StatusCode;
use futures_util::future::LocalBoxFuture;
use uuid::Uuid;

use super::characterization::{
    Actor, Built, Case, Db, Env, Fixture, Matrix, Suite, TestDirs, Tier, Transport, Who,
    assert_case_names_unique_and_snapshot_safe, assert_every_case_has_a_recorded_snapshot,
    assert_every_route_has_a_database_tier_denial, assert_every_route_has_a_success_and_a_denial,
    assert_in_scope_routes_covered_or_listed, assert_no_orphan_snapshots,
    assert_reasons_documented, build_database_app, build_database_app_wrapping_audit, call, case,
    code_of, matrix, run_suite,
};
use super::cluster_fixture;
use super::connect_postgres;
use super::fake_agent::AgentScript;
use super::pg_test_harness::TestDb;

mod berserk2_qa151;
mod berserk_s2_g1;
mod berserk_s2g2b;
mod o6_reach;
mod qa151;
mod qa198;
mod qa205;
mod qa206;
mod qa_o6d;
mod qa_run8_be_permit;
mod qa_sraw13c;
mod qa_vezha146;
mod qa_vezha189;
mod sraw13_audit_xdiff;
mod sraw13_qa_xdiff2;

const SUITE_NAME: &str = "streaming";

/// In-scope routes that no case covers, as `("METHOD path", reason)`.
const UNCOVERED_ROUTES: &[(&str, &str)] = &[];

/// Branches of covered routes that are deliberately NOT characterised.
const UNCOVERED_BEHAVIOURS: &[(&str, &str)] = &[
    (
        "historical-metrics-stream, historical-metrics and metrics-range against TimescaleDB (VEZHA-31)",
        "the metrics database is a plain-Postgres stand-in (`seed_metrics`): `metric_samples` and `metric_samples_1m` are ordinary tables, so the handlers' SQL is recorded (chunking, coarsening by `intervalMinutes`, weighted averages, the error event of a failed chunk) but not the continuous aggregate's real-time union of materialised and raw rows, its refresh lag, compression or retention. The extension is not faked. `historical-metrics` and `metrics-range` stay owned and recorded by suite 2 with the same limit",
    ),
    (
        "live-telemetry: the 15 s SSE keep-alive",
        "the stream emits an event every second, so axum's keep-alive (15 s of silence) never fires there; it is proved on the historical stream, where a chunk query blocked by a table lock goes quiet (`sse_historical_stream_sends_a_keep_alive_comment_while_a_chunk_query_is_slow`)",
    ),
    (
        "live-telemetry, services and containers read from Redis when the agent is connected to another node",
        "`read_telemetry_from_redis` does a Redis `GET` of a protobuf sample; the Redis stub (suite 4) speaks only the evaluator's HMGET / HSET / EXPIRE, so only the hub path (this node's agent) and the no-sample answer are recorded",
    ),
    (
        "hub errors: `Agent not connected` 502 0x000D0012, `Send to agent failed` 502 0x000D0008 (a 500 before VEZHA-151)",
        "each needs the agent to vanish between `is_online` and the send, or its receiving half to close while the hub still lists it: a race a test cannot force deterministically. (`Command waiter dropped` 502 0x000D0008 (a 500 before VEZHA-151) is not in this list any more: since VEZHA-248 an agent that disconnects while a command is out ends the call at once, recorded by `an_agent_that_disconnects_mid_command_answers_at_once_with_the_waiter_dropped_502`.) What is recorded: no agent (502 0x000D0011, every route), the 30 s timeout (504 0x000D0013, by moving the paused clock in `a_silent_agent_makes_a_command_time_out_after_30_seconds_with_a_504` for the service command; the same `execute_agent_command_local` serves docker, forensic and integrity), an agent that answers success=false, and an agent that disappeared before the call",
    ),
    (
        "forensic-report and integrity routes: the 504 timeout and the agent's own error mapping beyond 'success=false'",
        "the hub path of those routes is the same `execute_agent_command_local` (recorded here for a JSON answer and for a failure in `forensic_and_integrity_proxies_reach_a_connected_agent_through_the_hub` and `a_failing_agent_through_the_hub_is_the_agents_text_in_a_500`); suite 4 keeps ownership of the routes and its snapshots are unchanged. What a REAL agent answers (watch documents, report chunks) is the agent's contract (VEZHA-49)",
    ),
    (
        "the NATS tunnel relay's silence watchdog (re-subscribe after 25 s without traffic, exponential backoff, give up after 6 attempts)",
        "`tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing` records the framing and subjects on the NATS stub; the 25 s / 5 s timers and the re-subscribe loop need a NATS server that drops subscriptions, which the stub does not model",
    ),
    (
        "WebSocket idle behaviour: the 10 s server ping is never answered-checked, no idle timeout, no per-user or per-server limit on sessions",
        "by code reading (`relay_local_loop`, `run_terminal_local_with_audit`): the server sends a ping every 10 s and ignores whether a pong comes back; a silent peer is detected only by a failed write. A test would have to wait out a TCP timeout",
    ),
    (
        "WebSocket frame size and backpressure: axum's default message limit (64 MiB) is not lowered, a tunnel has a 2048-message channel in each direction",
        "by code reading; a client frame is forwarded as ONE gRPC message to the agent whose own receive limit is the agent's contract, and the buffers are bounded by message COUNT, not bytes. Only the agent-to-backend limit (4 MiB, tonic's default) is proved: `tunnel_an_oversized_agent_message_tears_the_agent_connection_down`",
    ),
    (
        "RDP tunnels",
        "VNC only: the backend has one remote-desktop tunnel, `vnc` (command types VNC_START / VNC_STOP, `VncData` messages); there is no RDP route, command or message in it, so \"VNC / RDP opaque bytes\" means VNC. Its bytes are opaque to the backend and recorded byte for byte in both directions",
    ),
    (
        "`Ingress::start` (fake agent): the loopback port is picked by binding and releasing a listener, then handed to `run_ingress_server`, which takes an address and not a listener",
        "a test-harness race, not a product one: another process could take the port between the release and the rebind. Since VEZHA-183 the start is not counted ready on a TCP connect (a foreign listener would pass): it is ready when the server has bound the port itself (tonic binds before it first polls the stop signal, which tells `start_on_free_port`), and an attempt whose bind failed is retried on a new port, up to 8 times (`a_port_held_by_a_foreign_listener_is_not_counted_as_ours`). A bound listener still cannot be handed over without changing `run_ingress_server` (a production signature)",
    ),
    (
        "terminal / VNC / exec sessions over NATS for the failure paths: a NATS publish that fails, a subscribe that fails",
        "the NATS stub never fails a subscribe or publish; the success paths of the three tunnels, the typed-line audit of the NATS terminal and the NATS relay of the service / container / logs / prune commands ARE recorded (`tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing`, `service_container_and_prune_commands_ride_nats_when_the_agent_is_on_another_node`); the NATS command timeout and error codes are listed in suite 4",
    ),
    (
        "webStats / streamWeb elements beyond the fake sample's one entry each",
        "the fake agent's sample carries one nginx vhost and one traefik container with one top URL and one offender, and the live-telemetry snapshot `live_telemetry_with_the_other_optional_sections_asked_for` records their JSON shape; empty top lists, several vhosts and the real agent's values are the agent's contract (VEZHA-49)",
    ),
    (
        "the watchdog of the dashboard WebSocket",
        "`stream_admin_dashboard` wraps its socket in the same `run_ws_with_session_watchdog` as the tunnels, with `SessionRecheck::PlatformAdmin` (the account status and the STORED platform-admin flag, VEZHA-219: it ends at the next tick once the flag is not true, whether the demotion route or a verified request of that user wrote it); the blocked-user drop is proved for the terminal (`tunnel_watchdog_drops_a_blocked_user_and_a_removed_member_at_the_same_tick`) and not repeated per route, and `ws_session_recheck_tests` pins that `PlatformAdmin` asks for nothing more",
    ),
];

/// Pinned behaviour that looks wrong. Snapshots and tests record it as is;
/// changing it is a deliberate decision. Each entry names the proof and a
/// severity guess; every entry ends with its tracker id.
const PINNED_QUESTIONABLE: &[(&str, &str)] = &[
    (
        "prune_images_manager_can_prune_images / control_service_manager_can_restart_a_service / control_container_manager_can_restart_a_container / matrix_post_control_service / matrix_post_control_container / matrix_post_prune_images",
        "SEVERITY LOW (a product question, not a defect of the fix). Starting, stopping and restarting services and containers and pruning docker images need the Manager role or higher (`verify_server_manager_access`, 0x000B000A; a Viewer and an outsider are refused before anything reaches the agent: VEZHA-137, which was a HIGH bug: any member, a Viewer included, could do it). Manager is allowed on purpose and pinned; the terminal, VNC and docker exec need Admin or Owner (0x000B0009), so whether a Manager should be able to prune images (deleting data on the host), or to stop a service, when it cannot open a shell is undecided. Tech lead review: keep Manager. BR-017 gives no per-operation matrix, SDD-028-D and SDD-028-E reserve membership and server CRUD for Owner and Admin, UC-011 and UC-012 name no role, and an Admin-only rule would take the day-to-day operator role away from Manager without a spec reason. Also: the agent has no handler for the service commands 1 / 10 / 11 (agent/src/grpc/stream.rs ends in `_ => {}`; no commit ever added one), so a service start / stop / restart is accepted by the backend and then times out after 30 s with a 504: only container control and image prune act on a host today. Proof: snapshots (VEZHA-137)",
    ),
    (
        "container_logs_viewer_is_denied / container_logs_manager_is_denied / container_logs_as_cluster_admin / container_logs_as_platform_admin / matrix_get_container_logs / matrix_get_container_logs_without_an_agent",
        "SEVERITY LOW (a product question, not a defect of the fix; the defect, SEVERITY MEDIUM, was that a Viewer or Manager could read the logs of ANY container by id, with `tail` defaulting to 1000 lines, while container logs commonly carry credentials and personal data: VEZHA-141). Reading container logs now needs the Admin or Owner role (`verify_server_container_logs_access`, 0x000B000C, the ladder and the 403 shape of the terminal, VNC and docker exec gate 0x000B0009 with its own text; a platform admin passes; an outsider, a blocked and a deleted account are answered as before), decided right after sign-in, before the container id is read and before anything reaches the agent over the local stream or the NATS relay; on a server whose agent is offline a Viewer or Manager gets the 403, not the 502. Admin is the level of the three tunnels that reach the same data. A Manager may stop, restart and prune containers (0x000B000A, pinned above) but cannot read their logs: whether the log read should be Manager-level is undecided. Still open and NOT fixed here: the container id is not checked against the containers the agent reports (it is charset-validated since VEZHA-196, as is `tail`: see the entry below), a log read now writes one metadata-only audit row and the UI offers Logs and Exec only from Admin and Start / Stop / Restart / Prune only from Manager, showing the server text of a 403 (VEZHA-217). Proof: snapshots and tests (VEZHA-141)",
    ),
    (
        "control_service_name_with_shell_metacharacters_is_refused_with_a_400 / control_container_id_with_a_space_and_an_option_is_refused_with_a_400 / container_logs_tail_that_is_not_a_number_is_refused_with_a_400 / container_exec_container_id_with_a_space_and_an_option_is_refused_with_a_400 / the dedicated tests named under Proof",
        "SEVERITY LOW now (the defect, SEVERITY HIGH for the container id, is FIXED by VEZHA-196; it was guessed MEDIUM under VEZHA-140 and raised after the VEZHA-137 tech lead review checked it against a real dockerd). The service name, container id and `tail` used to be percent-decoded and handed to the agent unvalidated (`nginx; rm -rf /`, `web --privileged $(id)` and `-1; all` reached it as parameters, and neither name had to appear in the agent's last telemetry sample), and the agent put the id into the Docker API path with `format!(\"/containers/{id}/...\")` (docker_action, docker_logs) where `hyper::Request::builder().uri()` accepts `?` and `/`: the id `NAME/archive?path=/etc/hostname&x=` became `GET /containers/NAME/archive?path=/etc/hostname&x=/logs?...` (inspect with the container's Env, a file read out of the container, and `NAME/pause?x=` turning a restart into a pause; dot-dot segments were not honoured: the daemon answers 301 and the agent does not follow it), and for docker exec the id became an argument of `docker exec -it <id>` (a leading `-` is an option). Now, AFTER the role and membership check of each route (a Viewer, Manager or outsider is still answered 403 / 404 first), the backend refuses with a 400 and a code of its own: a container id outside `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` (Docker's charset; control, logs and, before the WebSocket upgrade, exec: 0x00030027), a service name outside `^[A-Za-z0-9_][A-Za-z0-9:_.@\\\\-]{0,255}$` (the systemd unit-name charset: 0x00030028), a `tail` that is not a whole number from 0 to 10000 (absent stays 1000; leading zeros are dropped before the agent is told: 0x00030029). Nothing reaches the agent, over the local stream or the NATS relay. The agent checks the container id again, the action and the cap of `tail` before any Docker path is built or the socket is touched, and `docker exec` gets `-it -- <id> /bin/sh`. Proof: the four snapshots (the 400 and `(none)` for the agent), `container_ids_outside_the_docker_charset_are_a_400_on_logs_and_control_and_never_reach_the_agent`, `service_names_that_are_not_a_unit_name_are_a_400_and_never_reach_the_agent`, `container_logs_tail_must_be_a_whole_number_up_to_10000_and_anything_else_is_a_400`, `the_role_and_the_membership_are_decided_before_the_id_the_service_name_and_tail_are_checked`, `container_exec_refuses_a_bad_container_id_at_the_handshake_and_starts_a_good_one`, `a_bad_id_name_or_tail_is_refused_before_anything_is_published_to_an_agent_on_another_node` and `docker_input_tests` here, the agent's `process/docker_tests.rs` (a fake Docker socket records every request) and `process/docker_input.rs`, and a run against a real dockerd (VEZHA-196). Still open: the id is not checked against the containers the agent reports (a valid name of a container the agent does not list is passed on, and the daemon answers 404), a Manager can still start, stop or restart any container of the host by its id or name, and the service commands 1 / 10 / 11 still reach no handler in the agent (service control times out: pinned above), so the service-name rule protects the day the agent gains one (VEZHA-140)",
    ),
    (
        "control_service_restart_as_owner / control_container_restart_as_owner / prune_images_as_owner / container_logs_default_tail_is_1000 / vnc_as_owner_starts_and_stops_a_session / container_exec_as_owner_starts_and_stops_a_session / tunnel_docker_exec_relays_bytes_like_a_terminal_and_names_the_container",
        "SEVERITY MEDIUM-HIGH. Only the TERMINAL is audited among the routes of this suite (TerminalOpen / TerminalCommand / TerminalClose; the integrity and forensic writes of suite 4 have been audited since VEZHA-104, with `audit_server_write`, the helper these routes can use too). FIXED for container control, image pruning, container log reads, docker exec sessions and VNC sessions by VEZHA-217: an allowed call the agent did (control, prune, log read) writes one metadata-only row through `audit_server_write` (ContainerStart / ContainerStop / ContainerRestart / DockerImagesPrune / ContainerLogsRead with the container id and the tail, never the log content; `audit_log rows 3 -> 4` in those snapshots), a session writes an open and a close row (VncOpen / VncClose / DockerExecOpen / DockerExecClose) when an agent can be reached; no row for a denied caller, a failed agent or an offline agent, and a failing audit insert never fails the call. STILL OPEN: SERVICE control (start / stop / restart of a service) writes no audit row, and the rows of a session do not wait for the agent to confirm the start. Proof: snapshots and tests (VEZHA-142, VEZHA-217)",
    ),
    (
        "tunnel_terminal_audit_records_every_typed_line_including_a_secret_and_only_an_admin_can_read_it",
        "SEVERITY HIGH (reduced by VEZHA-138 part A, the recording itself is OPEN). The terminal audit buffers every typed line and stores it as a `TerminalCommand` row (not in the `TerminalClose` row: that one holds only the user's email), including a password typed at a `sudo` prompt (the buffer cannot know the echo is off); (the paste quirk, a block pasted in ONE frame stored as one merged line so that a command could hide behind a benign first line, was its own bug and is FIXED by VEZHA-156: one row per line, in order; proof `tunnel_terminal_audit_stores_one_row_per_line_of_a_pasted_block`). Since VEZHA-138 part A the cluster audit log is read by Owner and Admin only (suite 2, `matrix_get_audit`, 403 0x00070005 for Manager and Viewer), so a Viewer or Manager can no longer read an Admin's typed passwords, but any Admin, the Owner and a platform admin still can, and the rows hold the secrets at rest. Not fixed: the backend cannot tell an unechoed line from a command, and every option (record no input, redact by comparing with the echoed output, agent-side ECHO flag) is an audit-policy decision for the owner. Proof: test (VEZHA-138)",
    ),
    (
        "tunnel_terminal_keeps_relaying_between_the_revocation_and_the_next_watchdog_tick / tunnel_watchdog_ends_all_three_tunnels_* / tunnel_watchdog_never_closes_a_session_that_is_still_authorised / sse_live_telemetry_ends_at_the_next_tick_* / sse_live_telemetry_keeps_streaming_until_the_next_tick_after_the_user_is_blocked / sse_live_telemetry_keeps_streaming_to_a_member_even_when_demoted",
        "SEVERITY LOW now (the defect, SEVERITY HIGH, is FIXED by VEZHA-139: a removed or demoted Admin kept a root shell in a terminal / VNC / docker exec for the rest of the session, and a blocked, removed or deleted user's live-telemetry SSE stream never ended). A session is authorised at its upgrade and re-checked every 60 s (`run_ws_with_session_watchdog`, `session_watchdog`): the account status first, then the gate of the upgrade (the Admin gate for the three tunnels, membership for the SSE stream); a 403 or 404 ends the session (WebSocket: dropped with no close frame and no reason, so the browser cannot tell a revocation from a network error; SSE: the body simply ends, no final event), a tick that gets no answer keeps it. What stays open and is NOT fixed here: (1) the window, up to 60 s while the database answers (plus the tick's queries), between a revocation and the end of the session (nothing is checked per frame or per event); (2) a database outage: the revocation latency is up to 60 s while the database answers, and during a database outage until the next tick that can read the status; since VEZHA-214 a NON-administrator's session ends after SESSION_UNANSWERED_TICK_LIMIT (default 5) consecutive unanswered ticks, an administrator's session (a tunnel, the dashboard socket, a platform admin's or full-command-line stream) is exempt (the repair terminals of the outage); (3) the platform-admin claim lives in the identity provider and is read at the upgrade; since VEZHA-219 the tick reads the STORED flag, so a platform admin demoted through the route, or whose next request carries a verified token without the role, loses the dashboard socket and the tunnels and streams that only the flag gave them (a cluster Owner or member keeps what the cluster gives) at the next tick, but one whose role is withdrawn only at the identity provider and who makes no further request keeps them until the flag is written (the bound), and the route has no lasting effect while the user's token still carries the role (see the pinned `PUT users/{id}/role` entry); (4) the dashboard socket is re-checked for the account status and that stored flag only; (5) was the historical-metrics SSE stream, authorised once and not re-checked: FIXED by VEZHA-220, it is cut by the same watchdog with the Admin gate it is let in by (`sse_historical_stream_ends_at_the_next_tick_when_*`). Proof: tests (the 60 s tick by the paused clock) (VEZHA-139)",
    ),
    (
        "the_token_query_parameter_is_ignored_by_the_streams_the_tunnels_and_the_dashboard / the_dashboard_takes_the_header_or_cookie_credential_of_the_tunnels_and_a_query_token_never_decides",
        "SEVERITY NONE now (the defect, SEVERITY MEDIUM, is FIXED by VEZHA-143, also VEZHA-99: `GET /api/platform-admin/dashboard` accepted the access token as `?token=` although the other streams and tunnels dropped the query token (TASK-039-D: tokens in URLs land in logs, browser history and Referer headers) and answer 401 to it; the most privileged socket was the one that still took it). The dashboard now reads the credential with `extract_bearer_token`, the function the tunnels use (the Authorization header or the `auth_token` cookie, which is what the frontend sends: its WebSocket URLs carry no token), and does not read the query at all: a request whose token is only in the query is the request with no credential (401, `0x0008000A`, the dashboard's own answer, nothing upgraded), a valid platform admin is let in by the header or the cookie, a non-admin is 403 and an invalid or expired token 401, and a platform admin's token in the query rescues no other credential. What stays: the answer text of a missing credential is the route's own (`missing bearer token`, code `0x0008000A`; the tunnels' is `missing token` with their own codes), and no code of the process logs a request line (no trace layer; the only `request.uri().path()` is in `csrf_guard` and logs nothing), so the query reaches no log line of this process (a reverse proxy in front would record it). Proof: tests (VEZHA-143, also VEZHA-99)",
    ),
    (
        "terminal_refuses_a_foreign_origin",
        "SEVERITY NONE now (the defect, SEVERITY LOW, is FIXED by VEZHA-144; this snapshot was `terminal_accepts_a_foreign_origin` and recorded the 101: no WebSocket handshake checked the Origin header, so a handshake with `Origin: https://evil.example` and a valid bearer token opened a terminal; the auth cookie is SameSite=Strict, which keeps a browser from attaching it cross-site, so it was defence in depth that was missing, not an open hole). All four upgrade routes (dashboard, terminal, VNC, docker exec) now call ONE check before the credential is read: a request WITH an Origin header must be the origin of PUBLIC_BASE_URL (without it: the host of the request's own Host header), plus the frontend dev origins with INSECURE_DEV_COOKIES; anything else, `null` and several Origin headers are a 403 `0x000B0004`, `WebSocket origin is not allowed` (the text never echoes the Origin), nothing audited or registered. A request with NO Origin header (an agent, curl, a test; browsers always send one) is let through as before. Proof: this snapshot and the tests of `ws_origin_tests.rs` (VEZHA-144)",
    ),
    (
        "tunnel_terminal_follows_the_cluster_of_the_server_not_the_one_of_the_path / tunnel_vnc_follows_the_cluster_of_the_server_not_the_one_of_the_path / tunnel_docker_exec_follows_the_cluster_of_the_server_not_the_one_of_the_path / live_telemetry_through_another_clusters_path_is_refused_like_an_unknown_server / historical_stream_through_another_clusters_path_is_refused_like_an_unknown_server / services_through_another_clusters_path_are_refused_like_an_unknown_server",
        "FIXED by VEZHA-145 (SEVERITY LOW; the terminal's audit part by VEZHA-138). It was: the `{cluster_id}` of the path was ignored by every route here (the server id alone decided; the terminal parsed it, a malformed one was a 400). Now a path whose cluster is not the cluster that OWNS the server answers exactly like an unknown server id of the route (404 0x00030024, before membership and role, for every caller including a platform admin; a malformed cluster id counts as another cluster, where the terminal said 400), nothing is started, published or audited, and the rows of a session on the right path go under the owning cluster. Proof: snapshots and the dedicated tests `tunnel_*_follows_the_cluster_of_the_server_not_the_one_of_the_path`, `container_control_through_the_path_of_another_cluster_is_refused_like_an_unknown_server`, `every_server_route_through_the_path_of_another_cluster_is_refused_like_an_unknown_server` (VEZHA-145)",
    ),
    (
        "tunnels_refuse_a_paused_or_unlicensed_server_before_any_session_or_audit_row",
        "SEVERITY LOW now (was LOW-MEDIUM, a business rule; FIXED by VEZHA-146 as an ORCHESTRATOR DEFAULT PENDING OWNER VETO, see TESTING.md for how to revert). It was: terminal, VNC and exec checked the caller's role only, never the server's licence or paused state, so the paused, unlicensed db-01 got a working terminal. Now, after the role gate (and the container id check of the exec), BEFORE the upgrade: a server paused by the platform is a 403 0x000B000F, a server with no licence in force a 403 0x000B0010 (paused is answered first), a lookup that fails a 503 0x000B0011; no session starts and no TerminalOpen / VncOpen / DockerExecOpen row is written. NOT exempt: a platform admin passes the role gate as before, not this one. STILL OPEN: a session already open when the server is paused or its licence lapses is not ended (the watchdog re-checks the role gate only), and an ingest mode of Ignore alone (neither paused nor unlicensed) does not refuse. Proof: test (VEZHA-146)",
    ),
    (
        "tunnel_terminal_an_exited_notification_relays_its_payload_and_closes_the_socket",
        "SEVERITY LOW now (FIXED by VEZHA-147; the defect was that the agent's own `exited` notification (action 4) was relayed as an empty binary frame without closing anything, so the socket of a terminal whose shell had exited stayed open). The frame that says the session is over (terminal and docker exec: `Exited`; VNC: `Stopped`; a VNC `Error` is only a notice and stays traffic) relays the payload it carries, if any (the agent puts `Failed to start terminal: ...` there), no empty message, and the browser's socket closes with a normal close frame (1000, a fixed reason). The other half of this finding, the browser's socket staying open and answering pings after the agent's STREAM ended until the user typed, was FIXED by VEZHA-199 (the end of a stream closes the tunnels opened on it) and now ends with the same normal close frame (VEZHA-147; before it the socket was dropped with no close frame, a plain 1006). What stays: the close frame cannot say the shell's exit code (the proto frame has none), and the end of the session is told by the agent, so an agent that dies without a frame is only noticed when its stream ends. Proof: tests (VEZHA-147: `grpc_modes/tunnel_end_tests.rs` with no database, `tunnel_terminal_an_exited_notification_relays_its_payload_and_closes_the_socket`, `tunnel_terminal_closes_when_the_agent_goes_away`)",
    ),
    (
        "tunnel_an_oversized_agent_message_tears_the_agent_connection_down",
        "SEVERITY LOW-MEDIUM. One agent message above tonic's 4 MiB default decode limit (a VNC frame, a telemetry sample, terminal output) is a stream error: the hub deregisters the agent and every session and the telemetry stop (the browser's sockets close with the stream since VEZHA-199; before, they stayed open on a dead tunnel). No limit is configured on the ingress server. Proof: test (VEZHA-148)",
    ),
    (
        "code reading (run_terminal_nats_with_audit, run_tunnel_via_nats, run_nats_tunnel_sub)",
        "SEVERITY LOW now (the defect, SEVERITY LOW-MEDIUM, is FIXED by VEZHA-240: the node that holds the agent's stream publishes an empty `vezha.tunnel-out.<session>.closed.<server id>` for each relayed session it recorded when that stream ends or is replaced, and both relay loops end on it with a normal close frame; proof: `a_relayed_tunnel_closes_when_the_agents_stream_on_the_other_node_ends` and its neighbours; what stays open: the message is best effort, so a lost one leaves the 209 s behaviour described below, and an older browser node forwards it as one empty frame and keeps that behaviour). The defect as found: a tunnel relayed over NATS (the browser on one node, the agent's stream on another) was NOT closed by the end of the agent's stream. VEZHA-199 closes the tunnels of a stream in the hub of the node that holds the stream (`deregister_if_current`); the relayed tunnel has no entry there (the node forwards bytes with `relay_tunnel_to_nats`), the node of the browser has no subject that says the stream ended, and a signal needs a new subject or message (a wire change, not made). Such a tunnel ends when the user closes it, when the session watchdog ends it (only on a revoked session), or when its relay gives up after 6 re-subscriptions to a silent subject: measured 209 s after the stream ended (VEZHA-199 QA; a LIVE idle agent sends a heartbeat frame about every 6 s, so a live idle terminal is not closed by this), whichever comes first: a user who types in the meantime gets nothing back. No existing message can carry the end: the relay loops of the browser node forward every message on `vezha.tunnel-out.{session}.>` to the socket as a binary frame and read nothing from the subject, so an empty or EOF frame would only reach the user's terminal. Follow-up (VEZHA-199 TL): the node that holds the stream records the relayed sessions it starts (the `start-*` messages of `vezha.tunnel.{server}.to-agent.{session}.start-*`) with the registration's generation and, when that generation ends or is replaced, publishes a message on a new subject of the same family, `vezha.tunnel-out.{session}.closed`; the browser node's relay loops, already subscribed to `vezha.tunnel-out.{session}.>`, end on a message whose subject ends in `.closed` (an older browser node forwards it as one empty frame). Proof: code reading, and the live measurement of the QA (VEZHA-199)",
    ),
    (
        "the_dashboard_counts_live_sessions_from_the_tunnel_registry / the_dashboard_drops_the_sessions_of_an_ended_agent_stream / the_dashboard_ignores_terminal_audit_rows",
        "SEVERITY LOW now (the defects are FIXED by VEZHA-149: `activeVncSessions` was the constant 0, and `activeTerminalSessions` paired a TerminalClose with EVERY earlier TerminalOpen audit row of the same user and server, so closing one of two concurrent terminals made both stop counting, and a session that died without a close row (a backend restart) counted as active for 24 h). Both fields are now the number of live tunnels of that kind in the hub's registry, one entry per session, plus the sessions relayed over NATS whose browser socket is on this node; a close takes one session off, the end or replacement of an agent stream takes off the tunnels it closes, and the audit log is not read. What stays: the counts are per backend node (a second business-api replica counts its own browser sockets only), and a docker-exec session is counted by neither field. Proof: tests (VEZHA-149)",
    ),
    (
        "historical_stream_viewer_is_denied / historical_stream_manager_is_denied vs matrix_live_telemetry",
        "SEVERITY LOW (inconsistent rule, same as suite 2's metrics routes). The historical stream needs cluster Admin (`require_server_cluster_admin_db`, codes 0x00FF0004 / 0x00FF0005), the live stream any member: a Viewer watches live telemetry but not the history of the same server. DECIDED by VEZHA-151 (an orchestrator default pending owner veto, see TESTING.md): accept and document. The history exposes the WHOLE STORED HISTORY of a server (any window the retention keeps, per-interval aggregates) while the live stream shows the current sample to any member, so the stricter rule for history is deliberate. Flip: lower the gate of `stream_historical_metrics` to the membership gate of the live stream, and the snapshots of the Viewer and Manager cases of the historical stream. Proof: snapshots (VEZHA-151)",
    ),
    (
        "sse_historical_stream_ends_with_an_error_event_when_the_first_chunk_fails / sse_historical_stream_ends_with_an_error_event_when_a_middle_chunk_fails / sse_historical_stream_ends_with_an_error_event_when_the_last_chunk_fails / sse_historical_stream_ends_with_the_error_event_when_the_metrics_database_goes_away / historical_stream_owner_four_hourly_chunks_then_done",
        "SEVERITY LOW now (the defect, SEVERITY LOW-MEDIUM, is FIXED by VEZHA-150: a chunk whose query failed was logged and sent as an EMPTY chunk (`metrics: []`) and the stream finished normally, so the client could not tell 'no data' from 'the database failed' and drew a silent gap). A chunk that cannot be read (its query fails, or the pool has no metrics connection) now ENDS the stream with an SSE event named `error` (the name a browser's EventSource routes to `onerror`) whose data is `{\"error\": \"failed to read historical metrics\", \"code\": \"0x000E0005\"}`, with no later chunk and no `done`; the cause is logged without the parameters of the query. What stays pinned: the `done` event carries `chunk` = `totalChunks` (4 of 4, one past the last data chunk; kept on purpose, the history view reads `chunk` of data events only and a history with no data is 0 of 0), and with a business database but no metrics database the route answers 500 0x000E0003 instead of an empty stream. Proof: tests and the snapshot of the healthy stream (VEZHA-150)",
    ),
    (
        "control_service_agent_failure_is_a_200_with_success_false / control_container_agent_failure_is_a_200_with_success_false / container_logs_agent_failure_is_a_200_with_success_false / prune_images_agent_failure_is_a_200_with_success_false",
        "SEVERITY LOW. When the agent reports that a command failed the route still answers 200 with `success: false` and the error text, while the forensic and integrity proxies of suite 4 turn the same failure into a 500 with the agent's text: two conventions for one situation. DECIDED by VEZHA-151 (an orchestrator default pending owner veto, see TESTING.md): keep both, they are two failure FAMILIES. A DOMAIN failure (the agent ran the command and reports it failed) keeps the shape of its route family: 200 + `success: false` for service, container, logs and prune (a result the UI renders), 500 `0x000D0033` for forensic and integrity (the proxy of a JSON document has no result to render). A TRANSPORT failure (the agent is not connected, the way to it or back broke, the NATS relay failed) is the same on EVERY route since VEZHA-151: 502 (`0x000D0011`, `0x000D0012`, `0x000D0008`, `0x000D0009`, `0x000D000A`, `0x000D000B`, `0x000D0014`), 504 on the 30 s timeout (`0x000D0013`, `0x000D0015`). That holds through the NATS relay too (BERSERK fix batch): the ingress node reports a hub error as `transport_error` next to `success: false`, the business node answers it as the local hub error, and an offline agent (no subscriber, the server's 'no responders') is the 502 `0x000D0011` at once. An answer that did not come back intact (an agent output that is not JSON `0x000D0034`, a reply that is no command result `0x00FF000D`) is a 502 as well. Only an `error` WITHOUT `transport_error` is a domain failure. Proof: snapshots (VEZHA-151) and `qa151`",
    ),
    (
        "live_telemetry_with_the_other_optional_sections_asked_for / live_telemetry_viewer_first_two_events / live_telemetry_default_flags_omit_services_and_containers / live_telemetry_without_include_processes_has_neither_process_key_nor_process_data_for_any_role / live_telemetry_streams_of_one_server_follow_their_own_include_processes_flag",
        "SEVERITY NONE now (the defect, SEVERITY LOW, is FIXED by VEZHA-152: the `processGroups` and `processEntries` keys were in every telemetry event whatever `includeProcesses` said, and with them the process data of the sample, the entries (command lines redacted below Admin since VEZHA-215) of the fake agent's three processes in every snapshot of a stream that never asked for them; the flag only registered the viewer so the collector was switched on, `build_telemetry_dto` copied the sample's process sections whatever the flag said). The two sections now obey the flag like services and containers: a stream without `includeProcesses=true` gets NEITHER key (absent, not an empty array: the key answers the flag, a client that asked for processes and has none still gets two empty arrays) and no process data; a stream with it gets the event it always got, byte for byte. The flags are fixed when the stream opens (the SSE route has no subscribe message), so there is no toggle within one stream: two streams of one server follow their own flag. Proof: snapshots and tests (VEZHA-152, VEZHA-215)",
    ),
    (
        "historical_stream_first_sample_mid_minute_keeps_that_minutes_bucket / historical_stream_server_with_one_sample_streams_that_one_point",
        "SEVERITY NONE now (the defect, SEVERITY LOW-MEDIUM, is FIXED by VEZHA-154). The chunk grid started at the first raw sample's exact time and ended at the newest one's, but the chunk query keeps buckets with `bucket >= chunk_start AND bucket < chunk_end` and a 1-minute bucket is stamped with its START: the bucket that CONTAINS a first sample taken 30 s into a minute was left out (the old snapshot showed 9.0 at :05 and no 7.0 at :00), a server with a single sample streamed one chunk whose range was empty (`bucket >= t AND bucket < t`) and so could never show that sample, and a bucket stamped exactly at the newest sample was left out. The grid now starts at the coarse bucket (the chunk query's own expression, so the first sample's bucket for any `intervalMinutes`) of the oldest sample and ends at the end of the minute of the newest one: a single sample is one chunk with its one point, no coarse bucket is split between two chunks, no bucket is sent twice or left out. A gap of an hour or more inside a sparse history still streams empty chunks (they count the hours). Proof: snapshots and tests, DB tier (VEZHA-154)",
    ),
    (
        "sse_web_stats_and_stream_web_flags_together_register_a_viewer_and_release_it_on_drop / sse_include_web_stats_alone_registers_a_viewer_and_releases_it_on_drop / sse_include_stream_web_alone_registers_a_viewer_and_releases_it_on_drop / sse_web_collectors_stay_on_until_the_last_of_two_web_viewers_leaves / sse_web_flags_of_a_caller_the_route_refuses_register_no_viewer / live_telemetry_with_the_other_optional_sections_asked_for",
        "SEVERITY LOW now (the defect, SEVERITY LOW-MEDIUM, is FIXED by VEZHA-155: `includeWebStats` and `includeStreamWeb` pushed the feature name `web_stats` into the viewer list, but `AgentHub::increment_viewers` knew only processes, containers and services and returned at once for `web_stats`, so no collector config was pushed and the agent's web collectors ran only when the cluster's policy listed them; the cluster page cannot list them, so a cluster that had saved its collectors never got web data however many viewers asked, while a comment said the flags enabled them). Now both flags register ONE `web_stats` viewer (the agent runs the access-log tailer and the Stream Web collector behind its one `WebStats` switch, `CollectorManager::apply_active_collectors`): the first viewer makes the hub push a config that lists the web collectors, the last one leaving (the stream's `ViewerGuard`: client drop, watchdog end, or a response never polled) switches them off after the 5 s debounce, a refused caller (401, 403, 404) registers nothing, and a cluster that runs them anyway keeps them. Across nodes the browser node sends the viewer in its own `web_stats_viewers` field of the NATS config message (its default list always names the web collectors, so the list cannot carry it). Who may read the stream is unchanged (membership only, no role or licence step), and the sections the flags copy are unchanged (`webStats` and `streamWeb` shapes are in the snapshot of `live_telemetry_with_the_other_optional_sections_asked_for`). Recorded, not changed: a Viewer-role member can start the web collectors on a host whose cluster policy left them out, exactly as every member role, the owner and a platform admin can start the containers collector (`sse_every_member_role_may_start_the_web_collectors_like_the_containers_one_and_nobody_else`); the cluster page now offers `web_stats` (value 16) in its collector list, so saving the list no longer drops it, and the proto comment of `CollectionFeature::WEB_STATS` no longer calls it always-on. Proof: tests (VEZHA-155)",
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
    metrics_note: "the cluster fixture's samples plus three hours of history for web-01 (an hour-aligned oldest sample and five 1-minute buckets in its first two hours, see seed_metrics)",
    db_note: "database: disposable Postgres with the cluster fixture of suite 2 (9 users, clusters A/B/C, servers web-01/db-01/b-01)",
    strict_coverage: true,
    uncovered_routes: UNCOVERED_ROUTES,
    uncovered_behaviours: UNCOVERED_BEHAVIOURS,
    pinned: PINNED_QUESTIONABLE,
    extra_snapshots: EXTRA_SNAPSHOTS,
};

/// The in-scope predicate: the dashboard socket and the server sub-resources
/// that stream or talk to the agent (everything `DEFERRED_GROUPS` held).
fn in_scope(path: &str) -> bool {
    if path == "/api/platform-admin/dashboard" {
        return true;
    }
    let Some(rest) = path.strip_prefix("/api/clusters/") else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').skip(1).collect();
    matches!(
        segments.as_slice(),
        [
            "servers",
            _,
            "live-telemetry"
                | "historical-metrics-stream"
                | "services"
                | "docker"
                | "terminal"
                | "vnc",
            ..
        ]
    )
}

#[test]
fn the_in_scope_predicate_selects_the_streaming_and_agent_routes() {
    for path in [
        "/api/platform-admin/dashboard",
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry",
        "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream",
        "/api/clusters/{cluster_id}/servers/{server_id}/services",
        "/api/clusters/{cluster_id}/servers/{server_id}/services/{service_name}/{action}",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/{container_id}/exec",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune",
        "/api/clusters/{cluster_id}/servers/{server_id}/terminal",
        "/api/clusters/{cluster_id}/servers/{server_id}/vnc",
    ] {
        assert!(in_scope(path), "{path}");
    }
    for path in [
        "/api/platform-admin/users",
        "/api/platform-admin/dashboard/x",
        "/api/clusters/{cluster_id}/servers/{server_id}",
        "/api/clusters/{cluster_id}/servers/{server_id}/pause",
        "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics",
        "/api/clusters/{cluster_id}/servers/{server_id}/metrics-range",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        "/api/clusters/{cluster_id}/stats",
        "/api/alert-rules",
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
async fn plain_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Plain).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn database_cases_match_their_snapshots() {
    run_suite(&SUITE, Tier::Database).await;
}

// ---------------------------------------------------------------------------
// The database world
// ---------------------------------------------------------------------------

/// The metrics stand-in: the cluster fixture's samples plus history for web-01
/// that makes the historical stream emit four hourly chunks. Everything is
/// aligned to the HOUR `H` of the seed time (so the minute the suite runs at does
/// not matter). Since VEZHA-20 the chunk grid is planned from the span of the 1-minute
/// aggregate (extended by the raw samples), the span `metrics-range` reports, so the
/// fixture's own buckets of 2026-01-01 (suite 2's data, next to raw samples of today) are
/// deleted first: they would stretch every stream to the 100-day bound and make its
/// snapshot depend on the date. The oldest raw sample at H-3h (with its bucket) sets the grid
/// ([H-3h, H-2h), [H-2h, H-1h), [H-1h, H), [H, now]); the first chunk holds four
/// 1-minute buckets at :07 (avg 10, 1 sample), :08 (avg 20, 1), :13 (avg 30, 2)
/// and :40 (avg 50, 4), the second one bucket at :07 (avg 40), the third and
/// fourth none. The `intervalMinutes` coarsening then shows: 1 minute -> four
/// buckets, 5 minutes -> {:07, :08} (avg 15), {:13} (30), {:40} (50), 30 minutes
/// -> {:07, :08, :13} (avg 22.5) and {:40} (50), 60 minutes -> one (avg 36.25), so
/// a clamp to 30 instead of 60 (or to 2 instead of 1) is visible.
fn seed_metrics<'a>(db: &'a TestDb, fixture: &'a Fixture) -> LocalBoxFuture<'a, ()> {
    Box::pin(async move {
        cluster_fixture::seed_metrics(db, fixture).await;
        let client = connect_postgres(db.url(), "streaming-metrics-stand-in")
            .await
            .expect("connect to the metrics stand-in");
        let web = fixture.id("server_id");
        client
            .batch_execute(
                "DELETE FROM metric_samples_1m WHERE bucket < timestamptz '2026-02-01 00:00:00+00'",
            )
            .await
            .expect("drop the fixture's buckets of 2026-01-01");
        client
            .batch_execute(&format!(
                "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                     ('{web}', 'cpu.total', 5, date_trunc('hour', NOW()) - interval '3 hours');
                 INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count) VALUES
                     (date_trunc('hour', NOW()) - interval '3 hours' + interval '7 minutes', '{web}', 'cpu.total', 10, 9, 11, 1),
                     (date_trunc('hour', NOW()) - interval '3 hours' + interval '8 minutes', '{web}', 'cpu.total', 20, 18, 22, 1),
                     (date_trunc('hour', NOW()) - interval '3 hours' + interval '13 minutes', '{web}', 'cpu.total', 30, 28, 33, 2),
                     (date_trunc('hour', NOW()) - interval '3 hours' + interval '40 minutes', '{web}', 'cpu.total', 50, 47, 52, 4),
                     (date_trunc('hour', NOW()) - interval '2 hours' + interval '7 minutes', '{web}', 'cpu.total', 40, 40, 40, 1);"
            ))
            .await
            .expect("seed the historical samples");
        // server-late: its first raw sample is 30 s into a minute, its last one is
        // fixed in the past (so the number of chunks never depends on the clock).
        // The 1-minute bucket that CONTAINS the first sample starts before it.
        let late = fixture.id("late_server_id");
        client
            .batch_execute(&format!(
                "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                     ('{late}', 'cpu.total', 7, date_trunc('hour', NOW()) - interval '3 hours' + interval '30 seconds'),
                     ('{late}', 'cpu.total', 9, date_trunc('hour', NOW()) - interval '3 minutes');
                 INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count) VALUES
                     (date_trunc('hour', NOW()) - interval '3 hours', '{late}', 'cpu.total', 7, 7, 7, 1),
                     (date_trunc('hour', NOW()) - interval '3 hours' + interval '5 minutes', '{late}', 'cpu.total', 9, 9, 9, 1);"
            ))
            .await
            .expect("seed server-late");
        // db-01 has exactly ONE raw sample (the fixture's, at the seed's NOW()): its 1-minute
        // bucket is derived from that sample, wherever the seed's clock stood, so the single
        // point of a one-sample history is there for the stream to send (VEZHA-154).
        let db_server = fixture.id("db_server_id");
        client
            .batch_execute(&format!(
                "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                     SELECT date_trunc('minute', recorded_at), server_id, metric_key,
                            metric_value, metric_value, metric_value, 1
                     FROM metric_samples WHERE server_id = '{db_server}';"
            ))
            .await
            .expect("seed the one point of db-01");
    })
}

/// The cluster fixture of suite 2 plus `server-late` in cluster A (a server whose
/// metric history starts in the middle of a minute, see [`seed_metrics`]).
fn seed(db: &TestDb) -> LocalBoxFuture<'_, Fixture> {
    Box::pin(async move {
        let mut fixture = cluster_fixture::seed(db).await;
        let late = Uuid::new_v4();
        fixture.ids.push(("late_server_id".to_string(), late));
        fixture.labels.push((late, "server-late".to_string()));
        let client = connect_postgres(db.url(), "streaming-fixture")
            .await
            .expect("connect to the test database");
        client
            .execute(
                "INSERT INTO servers (id, cluster_id, name, hostname, os, pinned_ip, platform_paused, ingest_mode, ip_stick_mode)
                 VALUES ($1, $2, 'late-01', 'late-01.example.test', 'linux', '', false, 'Active', true)",
                &[&late, &fixture.id("cluster_id")],
            )
            .await
            .expect("seed server-late");
        fixture
    })
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

const LIVE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry";
/// The live stream of a caller that asks for the process sections (VEZHA-152: without the flag
/// the event carries neither `processGroups` nor `processEntries`).
const LIVE_PROCESSES: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeProcesses=true";
const HISTORY: &str = "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream";
const SERVICES: &str = "/api/clusters/{cluster_id}/servers/{server_id}/services";
const SERVICE_RESTART: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/restart";
const CONTAINERS: &str = "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers";
const CONTAINER_RESTART: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/restart";
const CONTAINER_LOGS: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs";
const CONTAINER_EXEC: &str =
    "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec";
const PRUNE: &str = "/api/clusters/{cluster_id}/servers/{server_id}/docker/images/prune";
const TERMINAL: &str = "/api/clusters/{cluster_id}/servers/{server_id}/terminal";
const VNC: &str = "/api/clusters/{cluster_id}/servers/{server_id}/vnc";
const DASHBOARD: &str = "/api/platform-admin/dashboard";

const OBLIGING: Env = Env::Agent(AgentScript::Obliging);
const FAILING: Env = Env::Agent(AgentScript::Failing);

const ACTORS: &[Actor] = &[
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

const WS_HEAD: Transport = Transport::WebSocketHead;
const SSE_HEAD: Transport = Transport::Sse { events: 0 };

// ---------------------------------------------------------------------------
// The case table
// ---------------------------------------------------------------------------

fn cases() -> Vec<Case> {
    let mut all = memory_cases();
    all.extend(telemetry_cases());
    all.extend(history_cases());
    all.extend(service_cases());
    all.extend(docker_cases());
    all.extend(tunnel_cases());
    all.extend(dashboard_cases());
    all
}

fn memory_cases() -> Vec<Case> {
    vec![
        // no token at all: every one of these is a plain 401 before anything else
        case("live_telemetry_anonymous", "GET", LIVE).over_socket(),
        case("historical_stream_anonymous", "GET", HISTORY).over_socket(),
        case("services_anonymous", "GET", SERVICES),
        case("control_service_anonymous", "POST", SERVICE_RESTART),
        case("containers_anonymous", "GET", CONTAINERS),
        case("control_container_anonymous", "POST", CONTAINER_RESTART),
        case("container_logs_anonymous", "GET", CONTAINER_LOGS),
        case("prune_images_anonymous", "POST", PRUNE),
        case("terminal_anonymous", "GET", TERMINAL).websocket(0),
        case("vnc_anonymous", "GET", VNC).websocket(0),
        case("container_exec_anonymous", "GET", CONTAINER_EXEC).websocket(0),
        case("dashboard_anonymous", "GET", DASHBOARD).websocket(0),
        // the same, with a token the identity provider does not know
        case("terminal_with_a_garbage_token", "GET", TERMINAL)
            .creds(super::characterization::Creds::BadBearer)
            .websocket(0),
        case("dashboard_with_a_garbage_token", "GET", DASHBOARD)
            .creds(super::characterization::Creds::BadBearer)
            .websocket(0),
        // (VEZHA-33 F1: the cases of a signed-in user against a router with no business database
        // are gone: there is no user store to sign in to; the database tier has the same routes)
        // a handshake is required first: the in-process router answers 426
        case("terminal_without_an_upgrade_is_refused", "GET", TERMINAL).bearer_of(Who::User),
    ]
}

fn telemetry_cases() -> Vec<Case> {
    const FLAGS: &str = "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeServices=true&includeContainers=true";
    vec![
        case("live_telemetry_viewer_first_two_events", "GET", FLAGS)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .sse(2),
        // VEZHA-215: the fake agent's sample carries three processes, one with a secret on its
        // command line; the same first event as each role sees it. VEZHA-152: the stream asks
        // for the process sections (`includeProcesses=true`), which is what makes the event
        // carry them; the bodies are the ones recorded before, only the request line changed.
        case("live_telemetry_command_lines_as_viewer", "GET", LIVE_PROCESSES)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_command_lines_as_manager", "GET", LIVE_PROCESSES)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_command_lines_as_cluster_admin", "GET", LIVE_PROCESSES)
            .bearer_of(Who::ClusterAdmin)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_command_lines_as_owner", "GET", LIVE_PROCESSES)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_command_lines_as_platform_admin", "GET", LIVE_PROCESSES)
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        // VEZHA-152: no flag at all is no process sections either (before, the event carried
        // all three processes of the sample here)
        case("live_telemetry_default_flags_omit_services_and_containers", "GET", LIVE)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_with_the_other_optional_sections_asked_for", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeProcesses=true&includeWebStats=true&includeStreamWeb=true")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_without_telemetry_is_a_no_data_comment", "GET", LIVE)
            .bearer_of(Who::Owner)
            .shared_db()
            .sse(1),
        case("live_telemetry_authenticated_by_the_auth_cookie", "GET", LIVE)
            .creds(super::characterization::Creds::Cookie)
            .who(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
        case("live_telemetry_as_platform_admin", "GET", LIVE)
            .bearer_of(Who::Admin)
            .shared_db()
            .sse(1),
        case("live_telemetry_outsider_is_denied", "GET", LIVE)
            .bearer_of(Who::Outsider)
            .shared_db()
            .sse(1),
        case("live_telemetry_blocked_user_is_denied", "GET", LIVE)
            .bearer_of(Who::Blocked)
            .shared_db()
            .sse(1),
        case("live_telemetry_unknown_server_is_not_found", "GET", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/live-telemetry")
            .bearer_of(Who::Owner)
            .shared_db()
            .sse(1),
        case("live_telemetry_invalid_server_id", "GET", "/api/clusters/{cluster_id}/servers/not-a-uuid/live-telemetry")
            .bearer_of(Who::Owner)
            .shared_db()
            .sse(1),
        case("live_telemetry_through_another_clusters_path_is_refused_like_an_unknown_server", "GET", "/api/clusters/{other_cluster_id}/servers/{server_id}/live-telemetry")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db()
            .sse(1),
    ]
}

fn history_cases() -> Vec<Case> {
    const SLOW: &str = "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream?intervalMinutes=60";
    vec![
        case("historical_stream_owner_four_hourly_chunks_then_done", "GET", HISTORY)
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_interval_minutes_is_clamped_to_60", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream?intervalMinutes=1000")
            .bearer_of(Who::ClusterAdmin)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_interval_minutes_zero_is_clamped_to_one", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream?intervalMinutes=0")
            .bearer_of(Who::ClusterAdmin)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_interval_minutes_below_one_is_clamped_to_one", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream?intervalMinutes=-5")
            .bearer_of(Who::ClusterAdmin)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_first_sample_mid_minute_keeps_that_minutes_bucket", "GET", "/api/clusters/{cluster_id}/servers/{late_server_id}/historical-metrics-stream")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_server_with_one_sample_streams_that_one_point", "GET","/api/clusters/{cluster_id}/servers/{db_server_id}/historical-metrics-stream")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_server_without_samples_is_just_the_done_event", "GET", "/api/clusters/{other_cluster_id}/servers/{other_server_id}/historical-metrics-stream")
            .bearer_of(Who::Admin)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_as_platform_admin", "GET", SLOW)
            .bearer_of(Who::Admin)
            .env(Env::Metrics)
            .shared_db()
            .sse(10),
        case("historical_stream_viewer_is_denied", "GET", HISTORY)
            .bearer_of(Who::Viewer)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_manager_is_denied", "GET", HISTORY)
            .bearer_of(Who::Manager)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_outsider_is_denied", "GET", HISTORY)
            .bearer_of(Who::Outsider)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_blocked_user_is_denied", "GET", HISTORY)
            .bearer_of(Who::Blocked)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_unknown_server_is_not_found", "GET", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/historical-metrics-stream")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_invalid_server_id", "GET", "/api/clusters/{cluster_id}/servers/not-a-uuid/historical-metrics-stream")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_non_numeric_interval_is_a_query_error", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/historical-metrics-stream?intervalMinutes=abc")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .over_socket(),
        case("historical_stream_without_a_metrics_database_is_a_500", "GET", HISTORY)
            .bearer_of(Who::Owner)
            .shared_db()
            .over_socket(),
        case("historical_stream_through_another_clusters_path_is_refused_like_an_unknown_server", "GET", "/api/clusters/{other_cluster_id}/servers/{server_id}/historical-metrics-stream")
            .bearer_of(Who::Owner)
            .env(Env::Metrics)
            .shared_db()
            .sse(1),
    ]
}

fn service_cases() -> Vec<Case> {
    vec![
        // GET services: read from the hub's last telemetry sample
        case("services_without_telemetry_is_an_empty_list", "GET", SERVICES)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("services_viewer_lists_the_agents_services", "GET", SERVICES)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("services_outsider_is_denied", "GET", SERVICES)
            .bearer_of(Who::Outsider)
            .shared_db(),
        case("services_blocked_user_is_denied", "GET", SERVICES)
            .bearer_of(Who::Blocked)
            .shared_db(),
        case("services_unknown_server_is_not_found", "GET", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/services")
            .bearer_of(Who::Owner)
            .shared_db(),
        case("services_invalid_server_id", "GET", "/api/clusters/{cluster_id}/servers/not-a-uuid/services")
            .bearer_of(Who::Owner)
            .shared_db(),
        case("services_through_another_clusters_path_are_refused_like_an_unknown_server", "GET", "/api/clusters/{other_cluster_id}/servers/{server_id}/services")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        // POST services/{name}/{action}: a command to the agent
        case("control_service_restart_as_owner", "POST", SERVICE_RESTART)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .probes(&[AUDIT_ALL]),
        case("control_service_start_as_cluster_admin", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/start")
            .bearer_of(Who::ClusterAdmin)
            .env(OBLIGING)
            .own_db(),
        case("control_service_stop_as_platform_admin", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/stop")
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db(),
        case("control_service_manager_can_restart_a_service", "POST", SERVICE_RESTART)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .own_db(),
        case("control_service_viewer_is_denied", "POST", SERVICE_RESTART)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_outsider_is_denied", "POST", SERVICE_RESTART)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_blocked_user_is_denied", "POST", SERVICE_RESTART)
            .bearer_of(Who::Blocked)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_invalid_action", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/reload")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_the_agents_own_service_is_refused", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/services/vezha-agent.service/stop")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_name_with_shell_metacharacters_is_refused_with_a_400", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx%3B%20rm%20-rf%20%2F/restart")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("control_service_without_a_connected_agent_is_a_502", "POST", SERVICE_RESTART)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("control_service_agent_failure_is_a_200_with_success_false", "POST", SERVICE_RESTART)
            .bearer_of(Who::Owner)
            .env(FAILING)
            .shared_db(),
        case("control_service_unknown_server_is_not_found", "POST", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/services/nginx.service/restart")
            .bearer_of(Who::Owner)
            .shared_db(),
    ]
}

fn docker_cases() -> Vec<Case> {
    vec![
        case("containers_without_telemetry_is_an_empty_list", "GET", CONTAINERS)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("containers_viewer_lists_the_agents_containers", "GET", CONTAINERS)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("containers_outsider_is_denied", "GET", CONTAINERS)
            .bearer_of(Who::Outsider)
            .shared_db(),
        case("containers_blocked_user_is_denied", "GET", CONTAINERS)
            .bearer_of(Who::Blocked)
            .shared_db(),
        case("control_container_restart_as_owner", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .probes(&[AUDIT_ALL]),
        case("control_container_start_as_cluster_admin", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/start")
            .bearer_of(Who::ClusterAdmin)
            .env(OBLIGING)
            .own_db(),
        case("control_container_stop_as_platform_admin", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/stop")
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db(),
        case("control_container_manager_can_restart_a_container", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .own_db(),
        case("control_container_viewer_is_denied", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("control_container_outsider_is_denied", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db(),
        case("control_container_invalid_action", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/kill")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("control_container_id_with_a_space_and_an_option_is_refused_with_a_400", "POST", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged%20%24%28id%29/restart")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("control_container_without_a_connected_agent_is_a_502", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("control_container_agent_failure_is_a_200_with_success_false", "POST", CONTAINER_RESTART)
            .bearer_of(Who::Owner)
            .env(FAILING)
            .shared_db(),
        case("container_logs_default_tail_is_1000", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .probes(&[AUDIT_ALL]),
        case("container_logs_as_cluster_admin", "GET", CONTAINER_LOGS)
            .bearer_of(Who::ClusterAdmin)
            .env(OBLIGING)
            .own_db(),
        case("container_logs_as_platform_admin", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db(),
        case("container_logs_manager_is_denied", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .shared_db(),
        case("container_logs_viewer_is_denied", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("container_logs_tail_that_is_not_a_number_is_refused_with_a_400", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs?tail=-1%3B%20all")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db(),
        case("container_logs_outsider_is_denied", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db(),
        case("container_logs_without_a_connected_agent_is_a_502", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("container_logs_agent_failure_is_a_200_with_success_false", "GET", CONTAINER_LOGS)
            .bearer_of(Who::Owner)
            .env(FAILING)
            .shared_db(),
        case("prune_images_as_owner", "POST", PRUNE)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .probes(&[AUDIT_ALL]),
        case("prune_images_manager_can_prune_images", "POST", PRUNE)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .own_db(),
        case("prune_images_viewer_is_denied", "POST", PRUNE)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db(),
        case("prune_images_outsider_is_denied", "POST", PRUNE)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db(),
        case("prune_images_without_a_connected_agent_is_a_502", "POST", PRUNE)
            .bearer_of(Who::Owner)
            .shared_db(),
        case("prune_images_agent_failure_is_a_200_with_success_false", "POST", PRUNE)
            .bearer_of(Who::Owner)
            .env(FAILING)
            .shared_db(),
    ]
}

const AUDIT_OPEN: (&str, &str) = (
    "audit rows TerminalOpen",
    "SELECT count(*) FROM audit_log WHERE action = 'TerminalOpen'",
);
const AUDIT_ALL: (&str, &str) = ("audit_log rows", "SELECT count(*) FROM audit_log");
/// The OPEN rows of VNC and docker exec sessions (VEZHA-217): written before the session starts, so
/// they are there when the case sees the stop; the CLOSE rows come after it and would race the probe.
const AUDIT_VNC_OPEN: (&str, &str) = (
    "audit rows VncOpen",
    "SELECT count(*) FROM audit_log WHERE action = 'VncOpen'",
);
const AUDIT_EXEC_OPEN: (&str, &str) = (
    "audit rows DockerExecOpen",
    "SELECT count(*) FROM audit_log WHERE action = 'DockerExecOpen'",
);

fn tunnel_cases() -> Vec<Case> {
    vec![
        // ---- terminal ----
        case("terminal_as_owner_opens_and_stops_a_session", "GET", TERMINAL)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 9)
            .probes(&[AUDIT_OPEN]),
        case("terminal_as_cluster_admin", "GET", TERMINAL)
            .bearer_of(Who::ClusterAdmin)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 9),
        case("terminal_as_platform_admin", "GET", TERMINAL)
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 9),
        case("terminal_manager_is_denied", "GET", TERMINAL)
            .bearer_of(Who::Manager)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_viewer_is_denied", "GET", TERMINAL)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_outsider_is_denied", "GET", TERMINAL)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_blocked_user_is_denied", "GET", TERMINAL)
            .bearer_of(Who::Blocked)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_deleted_user_is_denied", "GET", TERMINAL)
            .bearer_of(Who::Deleted)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_server_of_another_cluster_is_denied", "GET", "/api/clusters/{other_cluster_id}/servers/{other_server_id}/terminal")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("terminal_unknown_server_is_not_found", "GET", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/terminal")
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket(0),
        case("terminal_invalid_server_id", "GET", "/api/clusters/{cluster_id}/servers/not-a-uuid/terminal")
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket(0),
        case("terminal_invalid_cluster_id_is_refused_like_an_unknown_server", "GET", "/api/clusters/not-a-uuid/servers/{server_id}/terminal")
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket(0),
        case("terminal_offline_agent_closes_the_socket_at_once", "GET", TERMINAL)
            .bearer_of(Who::Owner)
            .own_db()
            .websocket_closed_by_server()
            .probes(&[AUDIT_OPEN]),
        case("terminal_authenticated_by_the_auth_cookie", "GET", TERMINAL)
            .creds(super::characterization::Creds::Cookie)
            .who(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 9),
        case("terminal_refuses_a_foreign_origin", "GET", TERMINAL)
            .bearer_of(Who::Owner)
            .header("origin", "https://evil.example")
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        // ---- vnc ----
        case("vnc_as_owner_starts_and_stops_a_session", "GET", VNC)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 4)
            .probes(&[AUDIT_VNC_OPEN]),
        case("vnc_as_platform_admin", "GET", VNC)
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 4),
        case("vnc_viewer_is_denied", "GET", VNC)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("vnc_outsider_is_denied", "GET", VNC)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("vnc_unknown_server_is_not_found", "GET", "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/vnc")
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket(0),
        case("vnc_offline_agent_closes_the_socket_at_once", "GET", VNC)
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket_closed_by_server(),
        // ---- docker exec ----
        case("container_exec_as_owner_starts_and_stops_a_session", "GET", CONTAINER_EXEC)
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 17)
            .probes(&[AUDIT_EXEC_OPEN]),
        case("container_exec_as_platform_admin", "GET", CONTAINER_EXEC)
            .bearer_of(Who::Admin)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 17),
        case("container_exec_viewer_is_denied", "GET", CONTAINER_EXEC)
            .bearer_of(Who::Viewer)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("container_exec_outsider_is_denied", "GET", CONTAINER_EXEC)
            .bearer_of(Who::Outsider)
            .env(OBLIGING)
            .shared_db()
            .websocket(0),
        case("container_exec_container_id_with_a_space_and_an_option_is_refused_with_a_400", "GET", "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged%20%24%28id%29/exec")
            .bearer_of(Who::Owner)
            .env(OBLIGING)
            .own_db()
            .websocket_until_stop(0, 17),
        case("container_exec_offline_agent_closes_the_socket_at_once", "GET", CONTAINER_EXEC)
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket_closed_by_server(),
    ]
}

fn dashboard_cases() -> Vec<Case> {
    vec![
        case(
            "dashboard_as_platform_admin_streams_the_first_snapshot",
            "GET",
            DASHBOARD,
        )
        .bearer_of(Who::Admin)
        .shared_db()
        .websocket(1),
        case(
            "dashboard_with_a_metrics_database_counts_online_servers",
            "GET",
            DASHBOARD,
        )
        .bearer_of(Who::Admin)
        .env(Env::Metrics)
        .shared_db()
        .websocket(1),
        case("dashboard_cluster_owner_is_denied", "GET", DASHBOARD)
            .bearer_of(Who::Owner)
            .shared_db()
            .websocket(0),
        case("dashboard_outsider_is_denied", "GET", DASHBOARD)
            .bearer_of(Who::Outsider)
            .shared_db()
            .websocket(0),
        case("dashboard_blocked_user_is_denied", "GET", DASHBOARD)
            .bearer_of(Who::Blocked)
            .shared_db()
            .websocket(0),
        case("dashboard_deleted_user_is_denied", "GET", DASHBOARD)
            .bearer_of(Who::Deleted)
            .shared_db()
            .websocket(0),
        case(
            "dashboard_authenticated_by_the_auth_cookie",
            "GET",
            DASHBOARD,
        )
        .creds(super::characterization::Creds::Cookie)
        .who(Who::Admin)
        .shared_db()
        .websocket(1),
        case("dashboard_without_an_upgrade_is_refused", "GET", DASHBOARD)
            .bearer_of(Who::Admin)
            .shared_db(),
    ]
}

fn matrices() -> Vec<Matrix> {
    let plain_get = |name: &'static str, path: &'static str, env: Env| {
        matrix(name, ACTORS, Db::Shared).env(env).route("GET", path)
    };
    let plain_post = |name: &'static str, path: &'static str| {
        matrix(name, ACTORS, Db::Shared)
            .env(OBLIGING)
            .route("POST", path)
    };
    vec![
        matrix("live_telemetry", ACTORS, Db::Shared)
            .env(OBLIGING)
            .transport(SSE_HEAD)
            .route("GET", LIVE),
        matrix("historical_stream", ACTORS, Db::Shared)
            .env(Env::Metrics)
            .transport(SSE_HEAD)
            .route("GET", HISTORY),
        plain_get("get_services", SERVICES, OBLIGING),
        plain_post("post_control_service", SERVICE_RESTART),
        plain_get("get_containers", CONTAINERS, OBLIGING),
        plain_post("post_control_container", CONTAINER_RESTART),
        plain_get("get_container_logs", CONTAINER_LOGS, OBLIGING),
        // The agent of web-01 is offline: a caller below Admin must still get the role
        // denial (never the 502 that would show it the route reached the agent lookup).
        matrix("get_container_logs_without_an_agent", ACTORS, Db::Shared)
            .route("GET", CONTAINER_LOGS),
        plain_post("post_prune_images", PRUNE),
        matrix("terminal", ACTORS, Db::Own)
            .env(OBLIGING)
            .transport(WS_HEAD)
            .route("GET", TERMINAL),
        matrix("vnc", ACTORS, Db::Own)
            .env(OBLIGING)
            .transport(WS_HEAD)
            .route("GET", VNC),
        matrix("container_exec", ACTORS, Db::Own)
            .env(OBLIGING)
            .transport(WS_HEAD)
            .route("GET", CONTAINER_EXEC),
        matrix("dashboard", ACTORS, Db::Shared)
            .transport(WS_HEAD)
            .route("GET", DASHBOARD),
    ]
}

// ---------------------------------------------------------------------------
// Dedicated tests: what a snapshot cannot express (bytes, directions, closes,
// timings). All of them need the database tier (the fake agent is admitted
// against the servers table).
// ---------------------------------------------------------------------------

use std::time::{Duration, Instant};

use super::characterization::{scalar, token_spec};
use super::fake_agent::{self, Received};
use super::http_harness::{HttpResponse, next_client_ip};
use super::socket_harness::{
    NO_PROGRESS, Observed, PROGRESS_CAP, STEP, SseEvent, SseStream, WsClient, WsEvent, WsOutcome,
    http_request, sse_open, until_progress, within, ws_connect,
};
use super::{TERMINAL_AUDIT_CUT_MARKER, TERMINAL_AUDIT_LINE_CAP, TERMINAL_AUDIT_LINE_ROWS};

/// A database app with the fake agent of web-01 connected (see `Env::Agent`).
async fn agent_app(script: AgentScript) -> (Built, TestDirs) {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Agent(script), &dirs).await;
    (built, dirs)
}

/// `Authorization: Bearer <token of who>` plus a fresh client IP.
fn auth(built: &Built, who: Who) -> Vec<(String, String)> {
    let token = built
        .app
        .stub
        .mint(&token_spec(who, built.fixture.as_ref()));
    vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("x-forwarded-for".to_string(), next_client_ip()),
    ]
}

fn resolve(built: &Built, template: &str) -> String {
    built.fixture.as_ref().expect("a fixture").resolve(template)
}

/// Opens a tunnel WebSocket as `who` and returns it with the session id the
/// backend gave the fake agent in its start command (`start_cmd`).
async fn open_tunnel(
    built: &Built,
    who: Who,
    template: &str,
    start_cmd: i32,
) -> (WsClient, String) {
    let agent = built.agent.as_ref().expect("a fake agent");
    open_tunnel_on(built, agent, who, template, start_cmd).await
}

/// Waits until the fake agent has received a tunnel message that `pick` accepts.
async fn agent_got<T>(
    built: &Built,
    what: &str,
    mark: usize,
    pick: impl Fn(&Received) -> Option<T>,
) -> T {
    built
        .agent
        .as_ref()
        .expect("a fake agent")
        .wait_for(what, mark, STEP, pick)
        .await
}

/// The agent got EXACTLY ONE `stop` command for `session` since `mark`: the stop a normal end
/// sends must disarm the `AgentStopOnDrop` guard (VEZHA-139 QA), or the same stop goes out a
/// second time from the guard's `Drop`. The wait is a bounded real one: it can only make the
/// check pass late, never fail a correct run.
async fn assert_one_local_stop(built: &Built, mark: usize, stop: i32, session: &str) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stops = built
        .agent
        .as_ref()
        .expect("a fake agent")
        .received_since(mark)
        .iter()
        .filter(|r| match r {
            Received::Command {
                command_type,
                params,
                ..
            } => {
                *command_type == stop
                    && params.get("session_id").map(String::as_str) == Some(session)
            }
            _ => false,
        })
        .count();
    assert_eq!(
        stops, 1,
        "the agent must get one stop command {stop} for the session, got {stops}"
    );
}

fn terminal_data(session: &str, data: Vec<u8>, action: i32) -> impl Fn(&Received) -> Option<()> {
    let session = session.to_string();
    move |r| match r {
        Received::TerminalData {
            session_id,
            data: d,
            action: a,
        } if *session_id == session && *d == data && *a == action => Some(()),
        _ => None,
    }
}

fn vnc_data(session: &str, data: Vec<u8>, action: i32) -> impl Fn(&Received) -> Option<()> {
    let session = session.to_string();
    move |r| match r {
        Received::VncData {
            session_id,
            data: d,
            action: a,
        } if *session_id == session && *d == data && *a == action => Some(()),
        _ => None,
    }
}

/// Every byte value once, so nothing is reinterpreted as text or trimmed.
fn all_bytes() -> Vec<u8> {
    (0..=255u8).collect()
}

/// `len` bytes of a pattern that is not periodic over 256.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + i / 251) % 256) as u8).collect()
}

async fn expect_binary(ws: &mut WsClient, what: &str) -> Vec<u8> {
    match ws.expect_data(what, STEP).await {
        WsEvent::Binary(bytes) => bytes,
        other => panic!("expected a binary frame ({what}), got {other:?}"),
    }
}

/// Proves the socket is still open and in sync: a ping answered by a pong. Data
/// frames that arrive meanwhile are returned (a test that expects none asserts
/// the list is empty).
async fn ping_barrier(ws: &mut WsClient) -> Vec<WsEvent> {
    ws.send_ping(b"barrier").await;
    let mut seen = Vec::new();
    loop {
        match ws.next_event(STEP).await {
            Some(WsEvent::Pong(_)) => return seen,
            Some(WsEvent::Ping(_)) => {}
            Some(other @ (WsEvent::Binary(_) | WsEvent::Text(_))) => seen.push(other),
            Some(other) => panic!("the socket ended while waiting for a pong: {other:?}"),
            None => panic!("no pong within {STEP:?}"),
        }
    }
}

/// Polls a count query until it reaches `expected`; the audit rows of a tunnel are written by
/// the session task after the socket work. Progress-based (VEZHA-156 train 2 fix): the wait
/// fails only when the value has not changed for `NO_PROGRESS`, never because a loaded host
/// was slow.
async fn wait_for_count(built: &Built, sql: &str, expected: &str) {
    wait_for_count_progressing(built, sql, expected, None).await;
}

/// ONE connection for every poll of a wait. `scalar` opens a connection per call, and a wait
/// polls every 25 ms: on a loaded host the server side of the dropped connections is not gone
/// as fast as new ones come, and the probes themselves ran the database out of connections
/// ("failed to connect to characterization-scalar-probe database", train 2).
async fn probe_connection(built: &Built) -> tokio_postgres::Client {
    connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "streaming-wait-probe",
    )
    .await
    .expect("connect the probe")
}

/// `scalar` on a connection the caller keeps.
async fn probe_scalar(client: &tokio_postgres::Client, built: &Built, sql: &str) -> String {
    let fixture = built.fixture.as_ref().expect("a database app");
    client
        .query_one(fixture.resolve(sql).as_str(), &[])
        .await
        .expect("probe query")
        .get::<_, String>(0)
}

/// [`wait_for_count`] for a state that only appears at the END of work whose steps another
/// query shows: `progress_sql` (say the number of rows written so far) is what is watched for
/// movement while `sql` still has not reached `expected`. The rows of a session are written
/// one insert at a time (about 24 ms each on a quiet host, several times that under load) and
/// the close row comes after the last of them, so the count of the close row alone does not
/// move for the whole write.
async fn wait_for_count_progressing(
    built: &Built,
    sql: &str,
    expected: &str,
    progress_sql: Option<&str>,
) {
    let probe = probe_connection(built).await;
    let probe = &probe;
    until_progress(
        &format!("`{sql}` to return {expected}"),
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let value = probe_scalar(probe, built, sql).await;
            if value == expected {
                return Observed::Done(());
            }
            Observed::Pending(match progress_sql {
                Some(progress_sql) => format!(
                    "`{sql}` = {value}; progress `{progress_sql}` = {}",
                    probe_scalar(probe, built, progress_sql).await
                ),
                None => format!("`{sql}` = {value}"),
            })
        },
    )
    .await;
}

const TERMINAL_PATH: &str = TERMINAL;

// ---- terminal ---------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_relays_bytes_unchanged_in_both_directions() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;

    // client -> agent: binary frames arrive as TerminalData action 1, byte for byte
    for payload in [
        all_bytes(),
        b"ls -la\r".to_vec(),
        vec![0x00],
        vec![0x1b, 0x5b, 0x41, 0xff, 0xfe],
        pattern(100_000),
    ] {
        ws.send_binary(&payload).await;
        agent_got(
            &built,
            &format!("{} client bytes at the agent", payload.len()),
            0,
            terminal_data(&session, payload, 1),
        )
        .await;
    }

    // agent -> client: the same, as binary frames, in order
    for payload in [all_bytes(), vec![0xff; 3], pattern(60_000), b"$ ".to_vec()] {
        agent.send_terminal(&session, &payload, 1).await;
        assert_eq!(expect_binary(&mut ws, "agent bytes").await, payload);
    }
    let burst: Vec<Vec<u8>> = (0..50u8).map(|i| vec![i; 1 + i as usize]).collect();
    for chunk in &burst {
        agent.send_terminal(&session, chunk, 1).await;
    }
    for chunk in &burst {
        assert_eq!(&expect_binary(&mut ws, "a burst frame").await, chunk);
    }
    assert!(ping_barrier(&mut ws).await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_resize_messages_are_actions_and_other_text_is_dropped() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;

    // a text frame {"action":"resize"} and a binary frame holding the same JSON
    // both become TerminalData action 2 with the JSON bytes
    let resize = r#"{"action":"resize","cols":120,"rows":40}"#;
    let mark = built.agent.as_ref().unwrap().mark();
    ws.send_text(resize).await;
    agent_got(
        &built,
        "the text resize",
        mark,
        terminal_data(&session, resize.as_bytes().to_vec(), 2),
    )
    .await;
    let mark = built.agent.as_ref().unwrap().mark();
    ws.send_binary(resize.as_bytes()).await;
    agent_got(
        &built,
        "the binary resize",
        mark,
        terminal_data(&session, resize.as_bytes().to_vec(), 2),
    )
    .await;

    // any other text frame is dropped; JSON with another action is not a resize
    let mark = built.agent.as_ref().unwrap().mark();
    ws.send_text("hello from a text frame").await;
    ws.send_text(r#"{"action":"scroll"}"#).await;
    ws.send_binary(br#"{"action":"scroll"}"#).await;
    // the last one is binary, so it is DATA (action 1), the text ones are nothing
    agent_got(
        &built,
        "the binary non-resize JSON as data",
        mark,
        terminal_data(&session, br#"{"action":"scroll"}"#.to_vec(), 1),
    )
    .await;
    let after = built.agent.as_ref().unwrap().received_since(mark);
    let tunnel_messages: Vec<&Received> = after
        .iter()
        .filter(|r| matches!(r, Received::TerminalData { .. }))
        .collect();
    assert_eq!(
        tunnel_messages.len(),
        1,
        "only the binary frame reaches the agent: {after:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_drops_data_for_another_session_or_from_another_agent() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;

    // a second agent (the server db-01 of the same cluster) tries to inject into
    // the session of web-01's agent: dropped (TASK-039-B), nothing reaches the client
    let other = connect_db_server_agent(&built).await;
    let wrong_before = wrong_server_tunnel_frames(&built);
    other
        .send_terminal(&session, b"INJECTED BY ANOTHER AGENT", 1)
        .await;
    // the injected frame travels on ANOTHER gRPC stream than the marker below, so nothing orders
    // the two: the barrier is a command round trip through the other agent's stream, which the
    // backend reads in order (VEZHA-157)
    the_other_agents_tunnel_frame_was_handled_and_dropped(&built, &other, wrong_before).await;
    // data for a session nobody opened
    agent.send_terminal("no-such-session", b"STRAY", 1).await;
    // the marker proves the injected frames were not merely late
    agent.send_terminal(&session, b"marker", 1).await;
    assert_eq!(
        expect_binary(&mut ws, "the marker").await,
        b"marker".to_vec()
    );
    assert!(ping_barrier(&mut ws).await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_sessions_of_one_server_are_isolated() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut first, session_a) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let (mut second, session_b) = open_tunnel(&built, Who::ClusterAdmin, TERMINAL_PATH, 8).await;
    assert_ne!(session_a, session_b);
    agent.send_terminal(&session_a, b"for the first", 1).await;
    agent.send_terminal(&session_b, b"for the second", 1).await;
    assert_eq!(
        expect_binary(&mut first, "first").await,
        b"for the first".to_vec()
    );
    assert_eq!(
        expect_binary(&mut second, "second").await,
        b"for the second".to_vec()
    );
    first.send_binary(b"typed in the first").await;
    agent_got(
        &built,
        "the first's bytes",
        0,
        terminal_data(&session_a, b"typed in the first".to_vec(), 1),
    )
    .await;
    assert!(ping_barrier(&mut first).await.is_empty());
    assert!(ping_barrier(&mut second).await.is_empty());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_client_close_stops_the_agent_session_and_writes_the_close_audit() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mark = built.agent.as_ref().unwrap().mark();
    ws.send_close(1000, "bye").await;
    // the agent is told to stop exactly this session
    let stopped = agent_got(&built, "StopTerminal", mark, |r| match r {
        Received::Command {
            command_type: 9,
            params,
            ..
        } => params.get("session_id").cloned(),
        _ => None,
    })
    .await;
    assert_eq!(stopped, session);
    // the server answers the close by dropping the connection: no close frame
    let end = ws.expect_end("the server's side of the close", STEP).await;
    assert!(matches!(end, WsEvent::Ended | WsEvent::Error(_)), "{end:?}");
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "1",
    )
    .await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    // and told once: the normal path disarms the drop guard
    assert_one_local_stop(&built, mark, 9, &session).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_closes_when_the_agent_goes_away() {
    // Before VEZHA-199 the browser's socket stayed open and answered pings after the agent's
    // stream ended, until the user typed (the failed send ended it): a dead terminal that
    // looked connected (VEZHA-147). Now the end of the stream closes it by itself.
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    // the agent's stream ends: the hub deregisters it ...
    built.agent.as_mut().unwrap().disconnect();
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    within("the hub to deregister the agent", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // ... and the browser's socket closes with it, without a keystroke, with a normal close
    // frame and the fixed reason (VEZHA-147: it was dropped with no close frame before)
    let end = ws
        .expect_end("the session to end with the agent's stream", STEP)
        .await;
    assert_eq!(
        end,
        WsEvent::Close(Some((1000, "the agent's connection ended".to_string())))
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_an_exited_notification_relays_its_payload_and_closes_the_socket() {
    // VEZHA-147: the exited notification (TERMINAL_ACTION_EXITED = 4) used to be relayed as an
    // empty binary frame and the socket stayed open. Now the payload it carries is relayed (the
    // agent puts a last message there), no empty message is, and the socket closes with a normal
    // close frame; the session count is back to 0 and the audit rows are the usual ones.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    agent.send_terminal(&session, b"last words\r\n", 4).await;
    assert_eq!(
        expect_binary(&mut ws, "the exited notification's payload").await,
        b"last words\r\n".to_vec()
    );
    let end = ws
        .expect_end("the session to close after the exited frame", STEP)
        .await;
    assert_eq!(
        end,
        WsEvent::Close(Some((1000, "the session ended".to_string())))
    );
    // the audit trail of the session is exactly what a close writes today
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "1",
    )
    .await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    let hub = built.app.state.agent_hub.clone();
    assert_eq!(hub.tunnel_count().await, 0);
    // and an exited frame without a payload relays no empty message either
    let (mut second, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    agent.send_terminal(&session, b"", 4).await;
    let end = second
        .expect_end("the second session to close without an empty message", STEP)
        .await;
    assert!(matches!(end, WsEvent::Close(Some((1000, _)))), "{end:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_records_every_typed_line_including_a_secret_and_only_an_admin_can_read_it()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    // "sudo" asks for a password and the terminal does not echo it; the audit
    // buffer cannot know that and records the line as a command
    ws.send_binary(b"sudo -s\r").await;
    ws.send_binary(b"hunter2-not-a-real-password\r").await;
    agent_got(
        &built,
        "the second line",
        0,
        terminal_data(&session, b"hunter2-not-a-real-password\r".to_vec(), 1),
    )
    .await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        "2",
    )
    .await;
    let recorded = scalar(
        &built,
        "SELECT string_agg(metadata::text, ' ') FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await;
    assert!(
        recorded.contains("hunter2-not-a-real-password"),
        "{recorded}"
    );
    // the audit log is read by the Owner and the Admins only (VEZHA-138): a Viewer
    // and a Manager get a 403 that shows no row, the three roles that may read it
    // still see the secret (the recording itself is not changed here)
    for who in [Who::Viewer, Who::Manager] {
        let response = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/audit",
            None,
        )
        .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?}");
        assert_eq!(code_of(&response).as_deref(), Some("0x00070005"), "{who:?}");
        assert!(
            !response.text().contains("hunter2-not-a-real-password"),
            "{who:?}: the denied audit read shows the typed secret: {}",
            response.text()
        );
    }
    for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
        let response = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/audit",
            None,
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{who:?}");
        assert!(
            response.text().contains("hunter2-not-a-real-password"),
            "{who:?}: the audit read shows the typed secret: {}",
            response.text()
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_keeps_relaying_between_the_revocation_and_the_next_watchdog_tick() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::ClusterAdmin, TERMINAL_PATH, 8).await;
    ws.send_binary(b"before").await;
    agent_got(
        &built,
        "the first bytes",
        0,
        terminal_data(&session, b"before".to_vec(), 1),
    )
    .await;
    // the member is removed from the cluster, and (separately) blocked
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "tunnel-revoke")
        .await
        .expect("connect");
    let admin = built.fixture.as_ref().unwrap().id("admin_user_id");
    client
        .execute("DELETE FROM cluster_members WHERE user_id = $1", &[&admin])
        .await
        .expect("remove the member");
    client
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = $1",
            &[&admin],
        )
        .await
        .expect("block the user");
    // the session is not re-checked per frame, only by the 60 s watchdog tick (no tick
    // has happened here): both directions still work until the next one (VEZHA-139; the
    // tick itself is proved by the `tunnel_watchdog_*` tests below)
    ws.send_binary(b"after revocation").await;
    agent_got(
        &built,
        "bytes after revocation",
        0,
        terminal_data(&session, b"after revocation".to_vec(), 1),
    )
    .await;
    built
        .agent
        .as_ref()
        .unwrap()
        .send_terminal(&session, b"output after revocation", 1)
        .await;
    assert_eq!(
        expect_binary(&mut ws, "output after revocation").await,
        b"output after revocation".to_vec()
    );
    // but a NEW session is refused (the revocation is real)
    let addr = built.socket().await.addr();
    let outcome = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::ClusterAdmin),
    )
    .await;
    let WsOutcome::Refused(response) = outcome else {
        panic!("a blocked user opened a new terminal");
    };
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

/// Moves the clock past the 60 s re-authentication interval of the session
/// watchdog (`WS_REAUTH_INTERVAL`) without waiting: the clock is paused only for
/// the jump (the watchdog's database query is real I/O, which an auto-advancing
/// paused clock would not wait for) and resumed at once.
async fn let_the_watchdog_run() {
    jump(WATCHDOG_JUMP).await;
}

/// A tick, then a bounded REAL wait for the tick's queries: the jump of the clock returns
/// before the watchdog's database round trips have finished, so a test that wants to assert
/// a session is STILL open must give the check the time to (not) close it, or it proves
/// nothing (a mutation that made every tick close the session survived such a test: VEZHA-139).
/// A session that is expected to END is waited for with `expect_end` / `read_to_end` instead.
async fn tick_and_settle() {
    let_the_watchdog_run().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// How many events of a live-telemetry stream (one per second of REAL time, `telemetry_event_stream`)
/// may still come out between a tick of the session watchdog and the end of the stream
/// (VEZHA-37 TL review). The jump of the clock returns before the tick's database round trips have
/// run, and the stream keeps producing an event a second meanwhile, so the number of events that
/// slip out is the time the tick takes, which depends on the load of the host: a fixed `6` (six
/// seconds) failed three of these tests on a host with Postgres on one CPU and a CPU burner next
/// to it. The tick is bounded by `SESSION_TICK_TIMEOUT` (10 s): an answer later than that keeps
/// the session, so a stream that is still going after this many events is really not ended by
/// the tick (it would never end by itself: this bound still fails the test then).
const LIVE_EVENTS_WHILE_A_TICK_RUNS: usize =
    crate::http::ws_session::SESSION_TICK_TIMEOUT.as_secs() as usize + 10;

/// Is the stream still open? Drains what is already buffered (without waiting) and reports
/// whether the server ended it.
async fn sse_is_still_open(stream: &mut SseStream) -> bool {
    while stream.poll_event().await.is_some() {}
    !stream.ended()
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_drops_a_blocked_user_and_a_removed_member_at_the_same_tick() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    // A: a cluster Admin whose membership is removed; C: a platform admin who is blocked
    let (removed_member, _removed_session) =
        open_tunnel(&built, Who::ClusterAdmin, TERMINAL_PATH, 8).await;
    let (blocked_user, _) = open_tunnel(&built, Who::Admin, TERMINAL_PATH, 8).await;
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "watchdog")
        .await
        .expect("connect");
    let fixture = built.fixture.as_ref().unwrap();
    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&fixture.id("admin_user_id")],
        )
        .await
        .expect("remove the membership");
    client
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = $1",
            &[&fixture.id("platform_admin_user_id")],
        )
        .await
        .expect("block the platform admin");

    // the blocked user's socket is dropped: no close frame and no reason, the browser cannot tell a
    // revocation from a network error; the other session, whose owner lost the membership, is
    // dropped at the SAME tick (VEZHA-139: it used to go on for the rest of the session, a removed
    // Admin kept a root shell), the same way
    let mut sessions = vec![
        ("the blocked user's session", blocked_user),
        ("the removed member's session", removed_member),
    ];
    the_watchdog_ends_every_socket(&mut sessions, "a blocked user and a removed member").await;
}

// ---- session watchdog: membership and role (VEZHA-139) ------------------------
//
// An open tunnel or live-telemetry stream is authorised at its upgrade; every 60 s the
// watchdog asks the SAME gate again (the Admin gate for the three tunnels, the membership
// gate for the SSE stream). A 403 / 404 answer ends the session; a transient failure does
// not (the unit tests of `ws_session_recheck_tests` and the database outage test of
// `auth_db_outage_tests` pin that half). The tests here prove the wiring end to end: real
// sockets, real rows changed behind the open session, the clock jumped past one tick.

/// What happens to the rows behind an open session.
#[derive(Clone, Copy, Debug)]
enum Revoke {
    /// `app_users.blocked_at` (decided before the role: the pinned VEZHA-96 behaviour).
    Block,
    /// `app_users.deleted_at`.
    Delete,
    /// The `cluster_members` row of the cluster that owns web-01 is deleted.
    RemoveMember,
    DemoteToManager,
    DemoteToViewer,
    /// The server row is deleted.
    DeleteServer,
    /// web-01 moves to cluster-b, which the member does not belong to.
    MoveServerToAClusterOfNoAccess,
}

impl Revoke {
    fn sql(self, fixture: &Fixture, user: &str) -> String {
        let (user, cluster, server) = (
            fixture.id(user),
            fixture.id("cluster_id"),
            fixture.id("server_id"),
        );
        match self {
            Revoke::Block => format!("UPDATE app_users SET blocked_at = NOW() WHERE id = '{user}'"),
            Revoke::Delete => {
                format!("UPDATE app_users SET deleted_at = NOW() WHERE id = '{user}'")
            }
            Revoke::RemoveMember => format!(
                "DELETE FROM cluster_members WHERE user_id = '{user}' AND cluster_id = '{cluster}'"
            ),
            Revoke::DemoteToManager => format!(
                "UPDATE cluster_members SET role = 'Manager' WHERE user_id = '{user}' AND cluster_id = '{cluster}'"
            ),
            Revoke::DemoteToViewer => format!(
                "UPDATE cluster_members SET role = 'Viewer' WHERE user_id = '{user}' AND cluster_id = '{cluster}'"
            ),
            Revoke::DeleteServer => format!("DELETE FROM servers WHERE id = '{server}'"),
            Revoke::MoveServerToAClusterOfNoAccess => format!(
                "UPDATE servers SET cluster_id = '{}' WHERE id = '{server}'",
                fixture.id("other_cluster_id")
            ),
        }
    }
}

/// A fake agent of db-01 (a second agent next to web-01's). db-01 has no identity secret and the
/// fixture has never seen it; since VEZHA-158 a bare-id hello for such a server is refused, so the
/// row is first marked seen, as a legacy server in service is (web-01 has a fixture
/// `last_seen_at`).
async fn connect_db_server_agent(built: &Built) -> fake_agent::FakeAgent {
    let server = built.fixture.as_ref().unwrap().id("db_server_id");
    run_sql(
        built,
        "db-01 seen",
        &format!(
            "UPDATE servers SET last_seen_at = NOW() - interval '1 day' WHERE id = '{server}'"
        ),
    )
    .await;
    fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await
}

/// The hub's count of tunnel frames that came from a server other than the session's.
fn wrong_server_tunnel_frames(built: &Built) -> u64 {
    built
        .app
        .state
        .agent_hub
        .agent_frame_stats()
        .wrong_server_tunnel_frames
}

/// The barrier of the "another agent's frame is dropped" proofs (VEZHA-157). The frame the OTHER
/// agent injected and the marker of the real agent travel on two gRPC streams, and nothing orders
/// two streams: a marker that overtook a frame that was merely LATE would let a server that
/// relays the injected frame pass. The backend reads ONE stream in order, so a command sent to
/// the other agent and answered on its stream cannot be answered before the frame the agent
/// sent first has been handled. After the round trip the frame has been handled, and the hub
/// counted exactly one frame for a session of another server (`wrong_before` is the count
/// before the injection): dropped, for that reason, not late and not lost.
async fn the_other_agents_tunnel_frame_was_handled_and_dropped(
    built: &Built,
    other: &fake_agent::FakeAgent,
    wrong_before: u64,
) {
    let hub = &built.app.state.agent_hub;
    let answer = within(
        "a command to round-trip through the other agent's stream",
        STEP,
        hub.send_command(other.server_id, 10, Default::default()),
    )
    .await
    .expect("the other agent's stream is registered and answers");
    assert!(answer.success, "{answer:?}");
    assert_eq!(
        wrong_server_tunnel_frames(built),
        wrong_before + 1,
        "the frame of the other agent must have been handled by now and counted as a frame for \
         a session of another server (dropped)"
    );
}

/// Runs `statement` on the test database behind `built`.
async fn run_sql(built: &Built, what: &str, statement: &str) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), what)
        .await
        .expect("connect");
    client
        .batch_execute(statement)
        .await
        .unwrap_or_else(|err| panic!("{what}: `{statement}` failed: {err}"));
}

/// The three remote-control tunnels of `who` on web-01, each with its own session.
async fn open_all_tunnels(built: &Built, who: Who) -> Vec<(&'static str, WsClient)> {
    vec![
        (
            "terminal",
            open_tunnel(built, who, TERMINAL_PATH, 8).await.0,
        ),
        ("vnc", open_tunnel(built, who, VNC, 3).await.0),
        (
            "docker exec",
            open_tunnel(built, who, CONTAINER_EXEC, 16).await.0,
        ),
    ]
}

/// Every socket answers a ping (open and in sync).
async fn assert_all_open(sockets: &mut [(&'static str, WsClient)], when: &str) {
    for (name, ws) in sockets {
        assert!(
            ping_barrier(ws).await.is_empty(),
            "the {name} tunnel {when}"
        );
    }
}

/// The end of `ws` (`Close`, `Ended` or `Error`; data, pings and pongs are skipped) within `limit`; `None` when it is
/// still open.
async fn end_of(ws: &mut WsClient, limit: Duration) -> Option<WsEvent> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ws.next_event(left).await? {
            end @ (WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_)) => return Some(end),
            _ => continue,
        }
    }
}

/// How many times the clock is jumped (a tick of the watchdog asked for) before sockets that a revocation should have
/// ended are declared open, when a tick of the round got NO answer. VEZHA-36 O6d, F-3 of the O6c QA: a tick that gets
/// no answer within `SESSION_TICK_TIMEOUT` (10 s: the connection and the queries, which a starved runner can delay
/// past that) keeps the session BY DESIGN and the next tick ends it, 60 s of real time later (measured: the sockets of
/// a test that waited 90 s ended 53 to 57 s after the jump in 5 of 12 runs at 1 cpu under six busy loops, 1.3 to 4.4 s
/// in the other 7). A jump of the clock makes the interval tick at once, so another jump is another tick. A tick that
/// WAS answered earns no other jump (VEZHA-36 O6e, F-3 of the O6d QA): see `watch_a_round`.
const WATCHDOG_TICKS_ASKED: usize = 3;

/// The pause between two looks of `watch_a_round` at the ticks of the watchdogs while it reads the sockets (a pause,
/// not a bound: nothing is asserted about how long anything takes).
const WATCHDOG_LOOK: Duration = Duration::from_millis(100);

/// One round of `the_watchdog_ends_every_socket`: until `deadline` (REAL time), the sockets not yet `ended` are read
/// to their end, which must carry no close frame (the convention of the watchdog since VEZHA-96).
async fn collect_ends(
    sockets: &mut [(&'static str, WsClient)],
    ended: &mut [bool],
    deadline: tokio::time::Instant,
) {
    for (index, (name, ws)) in sockets.iter_mut().enumerate() {
        if ended[index] {
            continue;
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(end) = end_of(ws, left).await {
            let silent = matches!(end, WsEvent::Ended | WsEvent::Error(_));
            assert!(silent, "{name}: {end:?}");
            ended[index] = true;
        }
    }
}

/// The names of the sockets that have not ended.
fn still_open(sockets: &[(&'static str, WsClient)], ended: &[bool]) -> Vec<&'static str> {
    let names = sockets.iter().map(|(name, _)| *name);
    names
        .zip(ended)
        .filter(|(_, done)| !**done)
        .map(|(name, _)| name)
        .collect()
}

/// Reads the sockets after one jump of the clock (`round`: the watchdogs as they were at the jump). Returns `true`
/// when every socket has ended, and `false` when `SESSION_TICK_TIMEOUT + STEP` of REAL time went by (a tick that
/// overran its bound keeps the sessions; its successor, one more jump away, asks again).
///
/// Panics at once, after `STEP` more of real time for the ends to reach the sockets, when EVERY tick of the round was
/// answered by the database and a socket is still open: the tick that decided on it said `Keep`, so the revocation
/// is not applied and no later tick is owed (VEZHA-36 O6e: a revocation that came one, two or three ticks late used to
/// pass, because the test jumped again and again until the sockets ended).
async fn watch_a_round(
    sockets: &mut [(&'static str, WsClient)],
    ended: &mut [bool],
    round: crate::http::ws_session::tick_probe::Round,
    what: &str,
) -> bool {
    let round_end = crate::http::ws_session::SESSION_TICK_TIMEOUT + STEP;
    let deadline = tokio::time::Instant::now() + round_end;
    let mut settle_by = None;
    loop {
        let now = tokio::time::Instant::now();
        match settle_by {
            Some(by) if now >= by => panic!(
                "the {:?} tunnel(s) were still open ({what}) after every tick of the watchdog was answered",
                still_open(sockets, ended)
            ),
            None if now >= deadline => return false,
            _ => {}
        }
        collect_ends(sockets, ended, now + WATCHDOG_LOOK).await;
        if ended.iter().all(|done| *done) {
            return true;
        }
        if settle_by.is_none() && round.every_tick_was_answered() {
            settle_by = Some(tokio::time::Instant::now() + STEP);
        }
    }
}

/// The events of `stream` after one jump of the clock (`round`: the watchdogs as they were at the jump), until the
/// stream ends, or until `SESSION_TICK_TIMEOUT + STEP` of REAL time went by (a tick that overran its bound keeps
/// the session), or, once EVERY tick of the round was answered and the stream is still open, `STEP` more for the end
/// to reach it: then the tick that decided on it said `Keep` and no later tick is owed. Returns the events and
/// whether the round ended that way (every tick answered, the stream open).
async fn events_until_the_round_is_over(
    stream: &mut SseStream,
    round: crate::http::ws_session::tick_probe::Round,
) -> (Vec<SseEvent>, bool) {
    let round_end = crate::http::ws_session::SESSION_TICK_TIMEOUT + STEP;
    let deadline = tokio::time::Instant::now() + round_end;
    let mut settle_by = None;
    let mut events = Vec::new();
    loop {
        let now = tokio::time::Instant::now();
        let over = settle_by.map_or(now >= deadline, |by| now >= by);
        if over {
            return (events, settle_by.is_some());
        }
        events.extend(stream.next_event(WATCHDOG_LOOK).await);
        if stream.ended() {
            return (events, false);
        }
        if settle_by.is_none() && round.every_tick_was_answered() {
            settle_by = Some(tokio::time::Instant::now() + STEP);
        }
    }
}

/// VEZHA-36 O6e: the SSE counterpart of `the_watchdog_ends_every_socket` for a stream that a revocation should end.
/// Jumps the clock and reads the stream to its end; when a tick of the round got no answer (the session is kept by
/// design) the clock is jumped again, up to `WATCHDOG_TICKS_ASKED` ticks in all. Returns the events of the LAST round
/// (the ones before it came out while an overrun tick was kept waiting, which a test of "the stream ends at the
/// tick" does not count). The caller asserts `ended()`: a stream that is open after a round in which every tick was
/// answered stays open here and fails there, at once. It replaced `let_the_watchdog_run()` followed by
/// `read_to_end(STEP, ..)`, which gave up after 10 s of silence (history streams) or `LIVE_EVENTS_WHILE_A_TICK_RUNS`
/// events (live streams): the time a tick may take before it is given up on.
async fn read_to_end_after_a_tick(stream: &mut SseStream) -> Vec<SseEvent> {
    rounds_to_the_end(stream, WATCHDOG_JUMP)
        .await
        .pop()
        .unwrap_or_default()
}

/// The first jump of the clock of `read_to_end_after_a_tick` and of every later one: past the 60 s re-authentication
/// interval of the session watchdog, so that each jump is one tick.
const WATCHDOG_JUMP: Duration = Duration::from_secs(61);

/// VEZHA-36 O6f: `read_to_end_after_a_tick` for a test that needs the events of EVERY round (one entry a round, the
/// last is the one that `read_to_end_after_a_tick` returns) and, when its first tick is not a full interval away, a
/// first jump of its own (`first_jump`; the later jumps, which an unanswered tick asks for, are `WATCHDOG_JUMP`).
/// Same rule as the helper: the rounds stop at the end of the stream or at the first round in which EVERY tick was
/// answered (a stream still open then was kept by an answer and fails at the caller's `ended()`), at most
/// `WATCHDOG_TICKS_ASKED` rounds.
async fn rounds_to_the_end(stream: &mut SseStream, first_jump: Duration) -> Vec<Vec<SseEvent>> {
    let mut rounds = Vec::new();
    for tick in 0..WATCHDOG_TICKS_ASKED {
        let round = crate::http::ws_session::tick_probe::round_begins();
        jump(if tick == 0 { first_jump } else { WATCHDOG_JUMP }).await;
        let (round_events, answered) = events_until_the_round_is_over(stream, round).await;
        rounds.push(round_events);
        if stream.ended() || answered {
            break;
        }
    }
    rounds
}

/// `rounds_to_the_end`, the events of all the rounds in one list.
async fn read_to_end_after_ticks_keeping_every_round(
    stream: &mut SseStream,
    first_jump: Duration,
) -> Vec<SseEvent> {
    rounds_to_the_end(stream, first_jump)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// Jumps the clock past the watchdog's interval and waits for every socket of `sockets` to end, with no close frame
/// (the convention of the watchdog since VEZHA-96: the browser cannot tell a revocation from a network error; it
/// replaced `assert_all_ended`, which waited `STEP` after one jump, at every site). A tick that overran
/// its bound keeps the sessions, so after `SESSION_TICK_TIMEOUT + STEP` of REAL time without an end the clock is
/// jumped again, up to `WATCHDOG_TICKS_ASKED` ticks in all; a session that a tick that ANSWERED does not end fails
/// the test as soon as the round is over (`watch_a_round`), it does not wait for another tick. A green run is not
/// slower than before: each wait returns at the end.
async fn the_watchdog_ends_every_socket(sockets: &mut [(&'static str, WsClient)], what: &str) {
    let mut ended = vec![false; sockets.len()];
    for _ in 0..WATCHDOG_TICKS_ASKED {
        let round = crate::http::ws_session::tick_probe::round_begins();
        let_the_watchdog_run().await;
        if watch_a_round(sockets, &mut ended, round, what).await {
            return;
        }
    }
    panic!(
        "the {:?} tunnel(s) did not end ({what}) after {WATCHDOG_TICKS_ASKED} ticks of the watchdog",
        still_open(sockets, &ended)
    );
}

/// A cluster Admin has a terminal, a VNC and a docker exec session open; `revoke` happens;
/// at the next tick all three end. One tick BEFORE the revocation closes nothing.
async fn the_watchdog_ends_all_three_tunnels_when(revoke: Revoke) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut sockets = open_all_tunnels(&built, Who::ClusterAdmin).await;
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "tunnel-revoke",
        &revoke.sql(fixture, "admin_user_id"),
    )
    .await;
    the_watchdog_ends_every_socket(&mut sockets, &format!("{revoke:?}")).await;
}

macro_rules! tunnel_revocation_tests {
    ($($name:ident => $revoke:expr,)*) => {$(
        #[tokio::test]
        #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
        async fn $name() {
            the_watchdog_ends_all_three_tunnels_when($revoke).await;
        }
    )*};
}

tunnel_revocation_tests! {
    tunnel_watchdog_ends_all_three_tunnels_of_a_blocked_user => Revoke::Block,
    tunnel_watchdog_ends_all_three_tunnels_of_a_deleted_user => Revoke::Delete,
    tunnel_watchdog_ends_all_three_tunnels_of_a_member_removed_from_the_cluster => Revoke::RemoveMember,
    tunnel_watchdog_ends_all_three_tunnels_of_an_admin_demoted_to_manager => Revoke::DemoteToManager,
    tunnel_watchdog_ends_all_three_tunnels_of_an_admin_demoted_to_viewer => Revoke::DemoteToViewer,
    tunnel_watchdog_ends_all_three_tunnels_when_the_server_is_deleted => Revoke::DeleteServer,
    tunnel_watchdog_ends_all_three_tunnels_when_the_server_moves_to_a_cluster_of_no_access => Revoke::MoveServerToAClusterOfNoAccess,
}

/// Nobody who is still authorised is ever closed, however many ticks pass: the Owner, a
/// platform admin and a grant holder (an Owner-equivalent of the cluster). The marker that the
/// watchdogs really ran is the session of a cluster Admin whose membership IS removed: it ends
/// at the first tick, the others are then ticked four more times and must still answer and relay.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_never_closes_a_session_that_is_still_authorised() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (cluster, outsider) = (fixture.id("cluster_id"), fixture.id("outsider_user_id"));
    // the grant holder: the outsider with a row of `cluster_access_grants` (an older
    // deployment's table that the test schema does not create)
    run_sql(
        &built,
        "grant",
        &format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{outsider}')"
        ),
    )
    .await;
    let (mut owner, owner_session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mut keepers = vec![
        ("owner", open_tunnel(&built, Who::Owner, VNC, 3).await.0),
        (
            "platform admin",
            open_tunnel(&built, Who::Admin, CONTAINER_EXEC, 16).await.0,
        ),
        (
            "grant holder",
            open_tunnel(&built, Who::Outsider, TERMINAL_PATH, 8).await.0,
        ),
    ];
    let mut marker = open_all_tunnels(&built, Who::ClusterAdmin).await;
    // The marker of the LAST extra tick (VEZHA-157): the first marker proves only that the FIRST
    // tick ran; a watchdog that stopped after it would keep every keeper open through the four
    // extra ticks below and the test would still pass. The Owner's terminal on db-01 is opened
    // now, survives the ticks before the last one (its row is untouched, asserted), and is
    // revoked (the server row deleted) just before the last tick: it ends only if the watchdog
    // of a session that has already passed three ticks ticks a fourth time and re-checks it.
    // db-01 is paused and unlicensed in the fixture: a session on it needs the licence and the
    // unpaused state since VEZHA-146
    license_db_server(&built).await;
    let late_agent = connect_db_server_agent(&built).await;
    let late_mark = late_agent.mark();
    let late_outcome = ws_connect(
        built.socket().await.addr(),
        &resolve(
            &built,
            "/api/clusters/{cluster_id}/servers/{db_server_id}/terminal",
        ),
        &auth(&built, Who::Owner),
    )
    .await;
    let WsOutcome::Open(mut late_marker, _) = late_outcome else {
        panic!("the Owner's terminal on db-01 was refused");
    };
    late_agent.session_of(8, late_mark).await;
    run_sql(
        &built,
        "revoke the marker",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    the_watchdog_ends_every_socket(&mut marker, "the marker session of the removed member").await;
    for tick in 1..=3 {
        let_the_watchdog_run().await;
        // a bounded real wait for the tick's queries (the clock is resumed)
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_all_open(&mut keepers, &format!("was closed at extra tick {tick}")).await;
        assert!(
            ping_barrier(&mut owner).await.is_empty(),
            "the owner's terminal at tick {tick}"
        );
        assert!(
            ping_barrier(&mut late_marker).await.is_empty(),
            "the late marker was closed at extra tick {tick}, before its revocation"
        );
    }
    // the LAST tick (VEZHA-36 O6e: it waited `STEP` after one jump for the end, like the sites the O6d
    // fixed: 7 runs of 12 timed out at 1 cpu under six busy loops with the whole family running)
    run_sql(
        &built,
        "revoke the late marker",
        &format!(
            "DELETE FROM servers WHERE id = '{}'",
            fixture.id("db_server_id")
        ),
    )
    .await;
    let mut late = vec![("the late marker", *late_marker)];
    the_watchdog_ends_every_socket(&mut late, "the late marker at the LAST tick").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_all_open(&mut keepers, "was closed at extra tick 4").await;
    assert!(
        ping_barrier(&mut owner).await.is_empty(),
        "the owner's terminal at tick 4"
    );
    drop(late_agent);
    // and it still relays
    owner.send_binary(b"still the owner").await;
    agent_got(
        &built,
        "bytes of the owner after five ticks",
        0,
        terminal_data(&owner_session, b"still the owner".to_vec(), 1),
    )
    .await;
}

/// A grant holder is an Owner-equivalent only while the grant row exists: delete the row and
/// the next tick ends the session, like any membership.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_ends_the_session_of_a_grant_holder_when_the_grant_is_deleted() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (cluster, outsider) = (fixture.id("cluster_id"), fixture.id("outsider_user_id"));
    run_sql(
        &built,
        "grant",
        &format!(
            "CREATE TABLE cluster_access_grants (cluster_id UUID NOT NULL, user_id UUID NOT NULL); \
             INSERT INTO cluster_access_grants (cluster_id, user_id) VALUES ('{cluster}', '{outsider}')"
        ),
    )
    .await;
    let mut sockets = vec![(
        "grant holder terminal",
        open_tunnel(&built, Who::Outsider, TERMINAL_PATH, 8).await.0,
    )];
    tick_and_settle().await;
    assert_all_open(&mut sockets, "was closed while the grant exists").await;
    run_sql(
        &built,
        "delete the grant",
        &format!("DELETE FROM cluster_access_grants WHERE user_id = '{outsider}'"),
    )
    .await;
    the_watchdog_ends_every_socket(&mut sockets, "the grant was deleted").await;
}

/// A change that leaves the session authorised does not end it: the member loses a DIFFERENT
/// cluster, or the server moves to a cluster where the member is still an Admin.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_keeps_a_session_when_the_change_leaves_the_member_an_admin() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let (admin, cluster_a, cluster_c, server) = (
        fixture.id("admin_user_id"),
        fixture.id("cluster_id"),
        fixture.id("empty_cluster_id"),
        fixture.id("server_id"),
    );
    let mut sockets = open_all_tunnels(&built, Who::ClusterAdmin).await;
    // the member loses cluster-c (a cluster that does not own web-01): nothing to end
    run_sql(
        &built,
        "unrelated membership",
        &format!(
            "DELETE FROM cluster_members WHERE user_id = '{admin}' AND cluster_id = '{cluster_c}'"
        ),
    )
    .await;
    let_the_watchdog_run().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_all_open(
        &mut sockets,
        "was closed when another cluster's membership went",
    )
    .await;
    // the server moves to cluster-c, where the same user is also an Admin (re-added)
    run_sql(
        &built,
        "move the server",
        &format!(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{cluster_c}', '{admin}', 'Admin'); \
             UPDATE servers SET cluster_id = '{cluster_c}' WHERE id = '{server}'; \
             DELETE FROM cluster_members WHERE user_id = '{admin}' AND cluster_id = '{cluster_a}'"
        ),
    )
    .await;
    let_the_watchdog_run().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_all_open(
        &mut sockets,
        "was closed when the server moved to a cluster where it is an Admin",
    )
    .await;
}

/// The three tunnels of an agent on ANOTHER node ride NATS (`run_*_session` takes the NATS
/// branch); the watchdog wraps the session the same way, so a removed member's NATS terminal
/// ends too.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_ends_a_nats_tunnel_of_a_member_removed_from_the_cluster() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let fixture = built.fixture.as_ref().unwrap();
    let server = fixture.id("server_id");
    let addr = built.socket().await.addr();
    let mut sockets = Vec::new();
    for (name, template, kind) in [
        ("terminal", TERMINAL_PATH, "start-terminal"),
        ("vnc", VNC, "start-vnc"),
        ("docker exec", CONTAINER_EXEC, "start-docker-exec"),
    ] {
        let outcome = ws_connect(
            addr,
            &resolve(&built, template),
            &auth(&built, Who::ClusterAdmin),
        )
        .await;
        let WsOutcome::Open(ws, _) = outcome else {
            panic!("the {name} handshake was refused");
        };
        let prefix = format!("vezha.tunnel.{server}.to-agent.");
        within(&format!("the {kind} message on NATS"), STEP, async {
            while !nats
                .published_on(&prefix)
                .iter()
                .any(|p| p.subject.ends_with(&format!(".{kind}")))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        sockets.push((name, *ws));
    }
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;
    run_sql(
        &built,
        "tunnel-revoke",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    the_watchdog_ends_every_socket(
        &mut sockets,
        "removed from the cluster, agent on another node",
    )
    .await;
    // the agent's side is stopped too (it used to keep the shell, the desktop capture and the
    // exec process of the revoked user: the watchdog cancels the relay before its stop message)
    let prefix = format!("vezha.tunnel.{server}.to-agent.");
    for kind in ["stop-terminal", "stop-vnc", "stop-docker-exec"] {
        within(&format!("the {kind} message on NATS"), STEP, async {
            while !nats
                .published_on(&prefix)
                .iter()
                .any(|p| p.subject.ends_with(&format!(".{kind}")))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

/// The agent is told to stop the session of every tunnel the watchdog ends (local stream), and
/// the terminal's close audit row is written: the watchdog cancels the relay future, which never
/// reached its tail (the stop command, the `TerminalClose` row).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_watchdog_stops_the_agent_side_session_and_closes_the_audit_trail() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let mut sockets = Vec::new();
    let mut sessions = Vec::new();
    for (name, template, start, stop) in [
        ("terminal", TERMINAL_PATH, 8, 9),
        ("vnc", VNC, 3, 4),
        ("docker exec", CONTAINER_EXEC, 16, 17),
    ] {
        let (ws, session) = open_tunnel(&built, Who::ClusterAdmin, template, start).await;
        sockets.push((name, ws));
        sessions.push((name, stop, session));
    }
    let mark = built.agent.as_ref().expect("a fake agent").mark();
    run_sql(
        &built,
        "tunnel-revoke",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    the_watchdog_ends_every_socket(&mut sockets, "removed from the cluster").await;
    for (name, stop, session) in sessions {
        let wanted = session.clone();
        agent_got(
            &built,
            &format!("the stop command {stop} of the {name} session"),
            mark,
            move |r| match r {
                Received::Command {
                    command_type,
                    params,
                    ..
                } if *command_type == stop && params.get("session_id") == Some(&wanted) => Some(()),
                _ => None,
            },
        )
        .await;
    }
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "audit")
        .await
        .expect("connect");
    let user = fixture.id("admin_user_id");
    within("the TerminalClose row of the ended terminal", STEP, async {
        loop {
            let row = client
                .query_one(
                    &format!(
                        "SELECT count(*)::bigint FROM audit_log \
                         WHERE action = 'TerminalClose' AND actor_id = '{user}'"
                    ),
                    &[],
                )
                .await
                .expect("count the close rows");
            if row.get::<_, i64>(0) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// A live-telemetry stream whose member is revoked ends at the next tick: no more events, the
/// body is closed (a plain end of the stream, like the WebSocket watchdog's plain drop; no final
/// event). `read_to_end` bounds how many events may still slip out while the tick's queries run.
async fn the_sse_stream_ends_at_the_next_tick_when(revoke: Revoke, who: Who, user: &str) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut stream = open_sse(&built, who, LIVE).await;
    assert_eq!(
        data_json(&stream.expect_event("the first event", STEP).await)["seq"],
        7
    );
    tick_and_settle().await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a tick that found the user authorised ended the stream"
    );
    assert_eq!(
        data_json(
            &stream
                .expect_event("an event after a tick that found it authorised", STEP)
                .await
        )["seq"],
        7
    );
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(&built, "sse-revoke", &revoke.sql(fixture, user)).await;
    let leftovers = read_to_end_after_a_tick(&mut stream).await;
    assert!(stream.ended(), "{revoke:?}: the stream must have ended");
    assert!(
        leftovers.len() < LIVE_EVENTS_WHILE_A_TICK_RUNS,
        "{revoke:?}: events kept coming after the tick"
    );
}

macro_rules! sse_revocation_tests {
    ($($name:ident => ($revoke:expr, $who:expr, $user:expr),)*) => {$(
        #[tokio::test]
        #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
        async fn $name() {
            the_sse_stream_ends_at_the_next_tick_when($revoke, $who, $user).await;
        }
    )*};
}

sse_revocation_tests! {
    sse_live_telemetry_ends_at_the_next_tick_when_the_user_is_blocked => (Revoke::Block, Who::Viewer, "user_id"),
    sse_live_telemetry_ends_at_the_next_tick_when_the_user_is_deleted => (Revoke::Delete, Who::Viewer, "user_id"),
    sse_live_telemetry_ends_at_the_next_tick_when_the_member_is_removed => (Revoke::RemoveMember, Who::Viewer, "user_id"),
    sse_live_telemetry_ends_at_the_next_tick_when_the_server_is_deleted => (Revoke::DeleteServer, Who::Viewer, "user_id"),
    sse_live_telemetry_ends_at_the_next_tick_when_the_server_moves_to_a_cluster_of_no_access => (Revoke::MoveServerToAClusterOfNoAccess, Who::Viewer, "user_id"),
}

/// What does NOT end a live-telemetry stream: a tick that finds the member authorised, and a
/// DEMOTION (the stream needs membership, not a role: an Admin demoted to Viewer still reads
/// the metrics the Viewer role reads). The marker that the watchdogs ran is the stream of a
/// Manager who is removed meanwhile: it ends, the other two go on across four more ticks.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_live_telemetry_keeps_streaming_to_a_member_even_when_demoted() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut viewer = open_sse(&built, Who::Viewer, LIVE).await;
    let mut admin = open_sse(&built, Who::ClusterAdmin, LIVE).await;
    let mut marker = open_sse(&built, Who::Manager, LIVE).await;
    for stream in [&mut viewer, &mut admin, &mut marker] {
        stream.expect_event("the first event", STEP).await;
    }
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "demote the admin and remove the manager",
        &format!(
            "{}; {}",
            Revoke::DemoteToViewer.sql(fixture, "admin_user_id"),
            Revoke::RemoveMember.sql(fixture, "manager_user_id")
        ),
    )
    .await;
    read_to_end_after_a_tick(&mut marker).await;
    assert!(marker.ended(), "the removed manager's stream must end");
    for tick in 1..=4 {
        // a REAL wait after each tick (see `tick_and_settle`): without it the checks of
        // these two streams have not run yet when the stream is looked at
        tick_and_settle().await;
        for (name, stream) in [("viewer", &mut viewer), ("demoted admin", &mut admin)] {
            assert!(
                sse_is_still_open(stream).await,
                "the {name} stream ended at extra tick {tick}"
            );
            let event = stream
                .expect_event(
                    &format!("an event of the {name} at extra tick {tick}"),
                    STEP,
                )
                .await;
            assert_eq!(data_json(&event)["seq"], 7, "{name}");
        }
    }
}

// ---- session watchdog: the platform-admin flag (VEZHA-219) --------------------------
//
// A session whose authority is the platform-admin claim of the token (the dashboard socket;
// a tunnel or the live-telemetry stream of a server of a cluster the user is not in) used to
// outlive the claim: the tick asked the account status and the gate with the `AuthContext`
// captured at the upgrade, so a platform admin demoted but not blocked kept the dashboard and
// every root tunnel until they closed it. The tick now reads the STORED flag with the account
// status; a captured platform admin whose flag is gone is asked again as a non-admin.

/// `Authorization: Bearer <token>` plus a fresh client IP, for a token that is not of the
/// standard cast's `Who`.
fn bearer(token: &str) -> Vec<(String, String)> {
    vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("x-forwarded-for".to_string(), next_client_ip()),
    ]
}

/// A second platform admin (a stored row and a token carrying the role): the one who demotes.
async fn seed_platform_admin(built: &Built, email: &str) -> (Uuid, String) {
    let client = connect_postgres(
        built.app.db.as_ref().unwrap().url(),
        "second-platform-admin",
    )
    .await
    .expect("connect");
    let user = super::oidc_stub::SeedUser::new(email).platform_admin();
    user.insert(&client).await;
    let token = built.app.stub.mint(&user.token_spec().admin());
    (user.id, token)
}

/// The dashboard socket of the holder of `token`, past its first snapshot.
async fn open_dashboard(built: &Built, token: &str) -> WsClient {
    let addr = built.socket().await.addr();
    let WsOutcome::Open(mut ws, _) = ws_connect(addr, DASHBOARD, &bearer(token)).await else {
        panic!("the dashboard refused a platform admin");
    };
    ws.expect_data("the first snapshot", STEP).await;
    *ws
}

/// A terminal of the holder of `token` on web-01, with the session id the agent was given.
async fn open_terminal_with(built: &Built, token: &str) -> (WsClient, String) {
    let agent = built.agent.as_ref().expect("a fake agent");
    let mark = agent.mark();
    let addr = built.socket().await.addr();
    let WsOutcome::Open(ws, _) =
        ws_connect(addr, &resolve(built, TERMINAL_PATH), &bearer(token)).await
    else {
        panic!("the terminal handshake was refused");
    };
    let session = agent.session_of(8, mark).await;
    (*ws, session)
}

/// The stored flag of `user` is cleared, as the route did before VEZHA-88 (the route now refuses
/// to change ANOTHER platform admin, 403 `0x00080042`; the identity provider's sync of a verified
/// token without the role writes the same flag). The test writes the flag itself, the thing the
/// watchdog reads; `_by_token` stays so the callers read as before.
async fn demote_through_the_route(built: &Built, _by_token: &str, user: Uuid) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "stored-flag-demotion")
        .await
        .expect("connect");
    let changed = client
        .execute(
            "UPDATE app_users SET is_admin = FALSE WHERE id = $1",
            &[&user],
        )
        .await
        .expect("clear the stored flag");
    assert_eq!(changed, 1, "the stored flag of the user to demote");
}

/// The stored platform-admin flag of `user` (`app_users.is_admin`), as text.
async fn stored_platform_flag(built: &Built, user: Uuid) -> String {
    scalar(
        built,
        &format!("SELECT is_admin::text FROM app_users WHERE id = '{user}'"),
    )
    .await
}

/// A platform admin who is not a member of the cluster of web-01 has the dashboard socket and
/// the three tunnels of web-01 (authority: the platform-admin flag); another platform admin
/// demotes them through the route. At the next tick all four end. A platform admin who is NOT
/// demoted keeps a dashboard socket and a terminal through the same tick.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_demoted_through_the_route_loses_the_dashboard_and_the_tunnels_of_a_foreign_cluster_at_the_next_tick()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let (_second, second_token) = seed_platform_admin(&built, "root-two@vezha.test").await;
    let mut victim_tunnels = open_all_tunnels(&built, Who::Admin).await;
    let mut victim_dashboard = open_dashboard(&built, &victim_token).await;
    let mut bystander_dashboard = open_dashboard(&built, &second_token).await;
    let mut bystander_tunnels = vec![(
        "terminal",
        open_terminal_with(&built, &second_token).await.0,
    )];
    tick_and_settle().await;
    assert_all_open(
        &mut victim_tunnels,
        "was closed by a tick that found it authorised",
    )
    .await;
    assert_all_open(
        &mut bystander_tunnels,
        "was closed by a tick that found it authorised",
    )
    .await;
    // (a dashboard socket pushes a snapshot every few seconds: the barrier skips them)
    ping_barrier(&mut victim_dashboard).await;
    ping_barrier(&mut bystander_dashboard).await;
    assert_eq!(stored_platform_flag(&built, victim).await, "true");

    demote_through_the_route(&built, &second_token, victim).await;
    assert_eq!(stored_platform_flag(&built, victim).await, "false");
    victim_tunnels.push(("dashboard", victim_dashboard));
    the_watchdog_ends_every_socket(&mut victim_tunnels, "the platform admin was demoted").await;
    tick_and_settle().await;
    assert_all_open(
        &mut bystander_tunnels,
        "of a platform admin nobody demoted was closed",
    )
    .await;
    ping_barrier(&mut bystander_dashboard).await;
}

/// The other writer of the stored flag: a platform admin whose identity provider no longer
/// gives them the role makes their next request, with a token that is verified and does not
/// carry the role (VEZHA-213: the stored flag follows a verified `NotAdmin`). The sockets they
/// opened before end at the next tick. The bound: only a request of THAT user (or the demotion
/// route) writes the flag.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_whose_next_request_carries_no_admin_role_loses_the_dashboard_and_the_tunnels_at_the_next_tick()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let withdrawn_token = built
        .app
        .stub
        .mint(&fixture.auth.platform_admin.token_spec());
    let mut sockets = open_all_tunnels(&built, Who::Admin).await;
    let mut dashboard = open_dashboard(&built, &victim_token).await;
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;
    ping_barrier(&mut dashboard).await;

    // no request of that user yet: the flag is as it was, and the sockets live through ticks
    tick_and_settle().await;
    assert_all_open(&mut sockets, "was closed before the flag changed").await;
    ping_barrier(&mut dashboard).await;
    assert_eq!(stored_platform_flag(&built, victim).await, "true");

    let addr = built.socket().await.addr();
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&withdrawn_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(stored_platform_flag(&built, victim).await, "false");
    sockets.push(("dashboard", dashboard));
    the_watchdog_ends_every_socket(
        &mut sockets,
        "the verified token no longer carries the role",
    )
    .await;
}

/// A cluster Owner who is also a platform admin: the terminal on their own cluster is held by
/// the cluster (an Owner passes the Admin gate on the cluster's own rows), the dashboard socket
/// by the platform flag. The demotion ends the dashboard and only the dashboard: the terminal
/// is asked again as the Owner they still are, goes on across further ticks and still relays.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_cluster_owner_who_is_also_a_platform_admin_keeps_the_terminal_when_demoted_and_loses_the_dashboard()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let owner = fixture.id("owner_user_id");
    let owner_token = built
        .app
        .stub
        .mint(&fixture.auth.owner.token_spec().admin());
    let (_second, second_token) = seed_platform_admin(&built, "root-three@vezha.test").await;
    let dashboard = open_dashboard(&built, &owner_token).await;
    let (mut terminal, session) = open_terminal_with(&built, &owner_token).await;
    // the request that opened the sockets made the stored flag what the token says
    assert_eq!(stored_platform_flag(&built, owner).await, "true");
    tick_and_settle().await;
    assert!(ping_barrier(&mut terminal).await.is_empty());

    demote_through_the_route(&built, &second_token, owner).await;
    assert_eq!(stored_platform_flag(&built, owner).await, "false");
    let mut dashboards = vec![("dashboard", dashboard)];
    the_watchdog_ends_every_socket(&mut dashboards, "the platform admin was demoted").await;
    for tick in 1..=3 {
        tick_and_settle().await;
        assert!(
            ping_barrier(&mut terminal).await.is_empty(),
            "the Owner's terminal ended at tick {tick} after the platform flag went"
        );
    }
    terminal.send_binary(b"still the owner").await;
    agent_got(
        &built,
        "bytes of the Owner after the platform flag went",
        0,
        terminal_data(&session, b"still the owner".to_vec(), 1),
    )
    .await;
}

/// The live-telemetry stream is held by the same flag when the user is not a member: a
/// demoted platform admin's stream ends at the next tick, the one of a platform admin nobody
/// demoted goes on.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_live_telemetry_of_a_demoted_platform_admin_ends_at_the_next_tick() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let (_second, second_token) = seed_platform_admin(&built, "root-four@vezha.test").await;
    let addr = built.socket().await.addr();
    let path = resolve(&built, LIVE);
    let mut demoted = sse_open(addr, &path, &bearer(&victim_token)).await;
    let mut bystander = sse_open(addr, &path, &bearer(&second_token)).await;
    for stream in [&mut demoted, &mut bystander] {
        assert_eq!(stream.head.status, StatusCode::OK);
        stream.expect_event("the first event", STEP).await;
    }
    tick_and_settle().await;
    assert!(sse_is_still_open(&mut demoted).await);

    demote_through_the_route(&built, &second_token, victim).await;
    read_to_end_after_a_tick(&mut demoted).await;
    assert!(
        demoted.ended(),
        "the demoted platform admin's stream must end"
    );
    tick_and_settle().await;
    assert!(
        sse_is_still_open(&mut bystander).await,
        "the stream of a platform admin nobody demoted ended"
    );
}

/// A request whose token CANNOT be verified (VEZHA-213: the key set is unreachable, the verdict
/// is `Unknown`) writes nothing: an identity-provider hiccup demotes nobody, and the sockets of a
/// platform admin go on through further ticks. The request itself is not elevated.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_platform_admin_whose_token_cannot_be_verified_keeps_the_dashboard_and_the_tunnels() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let mut sockets = open_all_tunnels(&built, Who::Admin).await;
    let mut dashboard = open_dashboard(&built, &victim_token).await;
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;

    // the key set cannot be fetched: the same user's next request is verified as `Unknown`
    built
        .app
        .stub
        .set_jwks_mode(super::oidc_stub::JwksMode::Status(500));
    built.app.clock.expire_key_set();
    let addr = built.socket().await.addr();
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&victim_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&me.body).contains("\"isPlatformAdmin\":false"),
        "the unverified request is not elevated: {:?}",
        me.body
    );
    assert_eq!(stored_platform_flag(&built, victim).await, "true");
    for tick in 1..=2 {
        tick_and_settle().await;
        assert_all_open(&mut sockets, &format!("was closed at tick {tick}")).await;
        ping_barrier(&mut dashboard).await;
    }
}

/// TL (VEZHA-219): a token of the same user with NO `realm_access.roles` claim (a narrower-scope
/// client: a CLI or service client of the realm) is silent: it demotes nobody, so the dashboard
/// and the tunnels of the platform admin go on through further ticks, and the request itself is
/// not elevated. Only a token that carries a role list without the role ends them, at the next tick.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_without_the_realm_role_claim_does_not_end_the_sockets_of_a_platform_admin() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let silent_token = built
        .app
        .stub
        .mint(&fixture.auth.platform_admin.token_spec().no_realm_access());
    let withdrawn_token = built
        .app
        .stub
        .mint(&fixture.auth.platform_admin.token_spec());
    let mut sockets = open_all_tunnels(&built, Who::Admin).await;
    let mut dashboard = open_dashboard(&built, &victim_token).await;
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;

    let addr = built.socket().await.addr();
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&silent_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&me.body).contains("\"isPlatformAdmin\":false"),
        "the silent request is not elevated: {:?}",
        me.body
    );
    assert_eq!(stored_platform_flag(&built, victim).await, "true");
    for tick in 1..=2 {
        tick_and_settle().await;
        assert_all_open(&mut sockets, &format!("was closed at tick {tick}")).await;
        ping_barrier(&mut dashboard).await;
    }

    // a token that carries a role list without the role is a decision: it ends them
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&withdrawn_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(stored_platform_flag(&built, victim).await, "false");
    sockets.push(("dashboard", dashboard));
    the_watchdog_ends_every_socket(&mut sockets, "a verified role list without the role").await;
}

/// QA (VEZHA-219): the stored flag is written by the request of THAT user (VEZHA-213) and by
/// the demotion route; when the write FAILS the request fails (`ensure_oidc_user_db` returns
/// the error: a 5xx), nothing is elevated and nothing is demoted. The sessions already open go
/// on (the stored flag did not change, so the tick has nothing to act on), a user whose
/// promotion could not be written gets no dashboard, and once the database takes the write the
/// same request demotes and the sockets end at the next tick.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failed_write_of_the_stored_flag_ends_nothing_and_elevates_nobody() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let withdrawn_token = built
        .app
        .stub
        .mint(&fixture.auth.platform_admin.token_spec());
    let mut sockets = open_all_tunnels(&built, Who::Admin).await;
    let mut dashboard = open_dashboard(&built, &victim_token).await;
    let late = super::oidc_stub::SeedUser::new("late-admin@vezha.test");
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "failed-flag-write")
        .await
        .expect("connect");
    late.insert(&client).await;
    let late_token = built.app.stub.mint(&late.token_spec().admin());
    client
        .batch_execute(
            "CREATE FUNCTION refuse_flag_write() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'the write of the flag is refused'; END $$ LANGUAGE plpgsql; \
             CREATE TRIGGER refuse_flag_write BEFORE UPDATE OF is_admin ON app_users \
             FOR EACH ROW EXECUTE FUNCTION refuse_flag_write()",
        )
        .await
        .expect("a trigger that refuses every write of the flag");
    let addr = built.socket().await.addr();

    // a demotion that cannot be written: the request fails, the flag stays, the sessions stay
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&withdrawn_token), &[]).await;
    assert!(
        me.status.is_server_error(),
        "the request whose flag write failed must fail: {} {:?}",
        me.status,
        me.body
    );
    assert_eq!(stored_platform_flag(&built, victim).await, "true");
    for tick in 1..=2 {
        tick_and_settle().await;
        assert_all_open(&mut sockets, &format!("was closed at tick {tick}")).await;
        ping_barrier(&mut dashboard).await;
    }

    // a promotion that cannot be written: the request fails and no dashboard opens
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&late_token), &[]).await;
    assert!(me.status.is_server_error(), "{} {:?}", me.status, me.body);
    assert_eq!(stored_platform_flag(&built, late.id).await, "false");
    match ws_connect(addr, DASHBOARD, &bearer(&late_token)).await {
        WsOutcome::Refused(response) => assert!(
            !response.status.is_success(),
            "refused with {}",
            response.status
        ),
        WsOutcome::Open(..) => {
            panic!("a user whose promotion could not be written got the dashboard")
        }
    }

    // the database takes the write again: the same request demotes and the sockets end
    client
        .batch_execute("DROP TRIGGER refuse_flag_write ON app_users")
        .await
        .expect("drop the trigger");
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&withdrawn_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(stored_platform_flag(&built, victim).await, "false");
    sockets.push(("dashboard", dashboard));
    the_watchdog_ends_every_socket(&mut sockets, "the flag was written at last").await;
}

/// QA (VEZHA-219): the route has no lasting effect while the user's token still carries the
/// role (pinned in `http_characterization_admin_tests`): the demoted platform admin's next
/// request, with the token that still says admin, writes the flag back. A demotion undone
/// before the tick ends nothing (the tick reads the flag, not the history); one that stays
/// ends everything at the first tick after it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_demotion_undone_by_the_next_request_of_the_admin_before_the_tick_ends_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let fixture = built.fixture.as_ref().unwrap();
    let victim = fixture.id("platform_admin_user_id");
    let victim_token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
    let (_second, second_token) = seed_platform_admin(&built, "root-five@vezha.test").await;
    let mut sockets = open_all_tunnels(&built, Who::Admin).await;
    let mut dashboard = open_dashboard(&built, &victim_token).await;
    tick_and_settle().await;
    assert_all_open(
        &mut sockets,
        "was closed by a tick that found it authorised",
    )
    .await;

    demote_through_the_route(&built, &second_token, victim).await;
    assert_eq!(stored_platform_flag(&built, victim).await, "false");
    let addr = built.socket().await.addr();
    let me = http_request(addr, "GET", "/api/auth/me", &bearer(&victim_token), &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(
        stored_platform_flag(&built, victim).await,
        "true",
        "the token still carries the role: the request promotes the user again"
    );
    for tick in 1..=2 {
        tick_and_settle().await;
        assert_all_open(&mut sockets, &format!("was closed at tick {tick}")).await;
        ping_barrier(&mut dashboard).await;
    }

    // and a demotion nobody undoes ends them at the first tick after it
    demote_through_the_route(&built, &second_token, victim).await;
    sockets.push(("dashboard", dashboard));
    the_watchdog_ends_every_socket(&mut sockets, "the demotion stayed").await;
}

// ---- VEZHA-215: full process command lines are for Admin and above --------------------

/// The process entry with `pid` of a telemetry event.
fn process_entry(event: &serde_json::Value, pid: u64) -> &serde_json::Value {
    event["processEntries"]
        .as_array()
        .expect("processEntries is an array")
        .iter()
        .find(|e| e["pid"] == pid)
        .unwrap_or_else(|| panic!("no process {pid} in {event}"))
}

/// What a caller sees in the process entries of one event (`raw`: the lines of the SSE frame):
/// with `full` the command lines as the agent sent them, without it the executable path (the
/// name when the agent knew none), the secret nowhere in the frame; the entries themselves, and
/// every other field of them, are there for everybody (redacted, not dropped).
fn assert_command_lines(who: &str, raw: &[String], full: bool) {
    let event = data_json(raw);
    let frame = raw.join("\n");
    assert_eq!(
        event["processEntries"].as_array().map(Vec::len),
        Some(3),
        "{who}: the entries are redacted, never dropped"
    );
    let (nginx, backup, kthread) = (
        process_entry(&event, 812),
        process_entry(&event, 4242),
        process_entry(&event, 2),
    );
    if full {
        assert_eq!(
            nginx["cmdline"], "nginx: master process /usr/sbin/nginx -g daemon on;",
            "{who}"
        );
        assert_eq!(backup["cmdline"], fake_agent::SECRET_COMMAND_LINE, "{who}");
        assert_eq!(kthread["cmdline"], "", "{who}");
        assert!(frame.contains(fake_agent::COMMAND_LINE_SECRET), "{who}");
    } else {
        assert_eq!(nginx["cmdline"], "/usr/sbin/nginx", "{who}");
        assert_eq!(backup["cmdline"], "/usr/local/bin/backup", "{who}");
        // no executable known: the process name stands in
        assert_eq!(kthread["cmdline"], "kthreadd", "{who}");
        assert!(
            !frame.contains(fake_agent::COMMAND_LINE_SECRET) && !frame.contains("--password"),
            "{who}: a secret of a command line reached the caller: {frame}"
        );
    }
    // the rest of the entry is the same for everybody
    assert_eq!(backup["exe"], "/usr/local/bin/backup", "{who}");
    assert_eq!(backup["name"], "backup", "{who}");
    assert_eq!(backup["user"], "svc", "{who}");
    assert_eq!(backup["ppid"], 812, "{who}");
    assert_eq!(backup["cpuPct"], 3.5, "{who}");
    assert_eq!(kthread["exe"], "", "{who}");
    assert_eq!(event["seq"], 7, "{who}");
}

/// The roles against the real tables: a Viewer and a Manager get the executable path in place
/// of the command line, a cluster Admin, the Owner and a platform admin the full line, on a
/// stream that asks for the process sections (VEZHA-152: the default stream carries none, see
/// `live_telemetry_without_include_processes_has_neither_process_key_nor_process_data_for_any_role`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn live_telemetry_command_lines_are_for_admin_owner_and_platform_admin_only() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    for path in [
        LIVE_PROCESSES,
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeProcesses=true&includeServices=true",
    ] {
        for (who, name, full) in [
            (Who::Viewer, "Viewer", false),
            (Who::Manager, "Manager", false),
            (Who::ClusterAdmin, "Admin", true),
            (Who::Owner, "Owner", true),
            (Who::Admin, "platform admin", true),
        ] {
            let mut stream = open_sse(&built, who, path).await;
            let event = stream.expect_event("the first event", STEP).await;
            assert_command_lines(&format!("{name} on {path}"), &event, full);
        }
    }
}

/// The process keys of one event of a stream (`raw`: the lines of its SSE frame): neither of them
/// is there, and no process datum is anywhere in the frame (no entry, no group, no command line,
/// no secret), only what the stream asked for.
fn assert_no_process_data(who: &str, raw: &[String]) {
    let event = data_json(raw);
    let frame = raw.join("\n");
    let object = event.as_object().expect("the event is an object");
    assert!(
        !object.contains_key("processGroups") && !object.contains_key("processEntries"),
        "{who}: a process key is in the event: {frame}"
    );
    for leak in [
        "processGroups",
        "processEntries",
        "groupmark",
        "kthreadd",
        "/usr/local/bin/backup",
        fake_agent::COMMAND_LINE_SECRET,
        "--password",
    ] {
        assert!(
            !frame.contains(leak),
            "{who}: process data ({leak}) is in the frame: {frame}"
        );
    }
    assert!(event["seq"].is_u64(), "{who}: the seq stayed");
    assert!(event["metrics"].is_array(), "{who}: the metrics stayed");
}

/// VEZHA-152: a stream that did not ask for the processes gets no process section, from every
/// kind of caller (the redaction level of the caller never mattered: there is nothing to redact),
/// with a sample that holds three process entries AND a process group, also next to the
/// other optional sections, and a stream that asked for them gets the same event as before.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn live_telemetry_without_include_processes_has_neither_process_key_nor_process_data_for_any_role()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let mut with_group = fake_agent::sample_telemetry(server);
    // a newer sample than the fixture's seq 7: the hub ignores one that is not newer
    with_group.seq = 8;
    with_group.process_groups = vec![crate::proto::v1::ProcessGroupSample {
        group_kind: 1,
        group_id: "exe:/opt/groupmark/worker".to_string(),
        ..Default::default()
    }];
    agent.send_telemetry(with_group.clone()).await;
    let hub = built.app.state.agent_hub.clone();
    let held = within(
        "the hub to hold the sample",
        Duration::from_secs(8),
        async {
            loop {
                match hub.latest_telemetry(server).await {
                    Some(sample) if !sample.process_groups.is_empty() => return sample,
                    _ => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        },
    )
    .await;
    assert_eq!(held, with_group, "the hub holds the sample as sent");
    assert_eq!(held.process_groups.len(), 1, "the sample has a group");
    assert_eq!(held.process_entries.len(), 3, "the sample has entries");
    for path in [
        LIVE,
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeProcesses=false",
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeServices=true&includeContainers=true&includeWebStats=true&includeStreamWeb=true",
    ] {
        for (who, name) in [
            (Who::Viewer, "Viewer"),
            (Who::Manager, "Manager"),
            (Who::ClusterAdmin, "Admin"),
            (Who::Owner, "Owner"),
            (Who::Admin, "platform admin"),
        ] {
            let mut stream = open_sse(&built, who, path).await;
            for round in 1..=2 {
                let event = stream.expect_event("an event", STEP).await;
                assert_no_process_data(&format!("{name} on {path}, event {round}"), &event);
            }
        }
    }
    // the same sample on a stream that asks: both sections, the group and the three entries
    let mut asked = open_sse(&built, Who::Owner, LIVE_PROCESSES).await;
    let event = data_json(&asked.expect_event("an event", STEP).await);
    assert_eq!(event["processEntries"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        event["processGroups"][0]["groupId"],
        "exe:/opt/groupmark/worker"
    );
    // and the hub's sample was not changed by any of them
    assert_eq!(
        built.app.state.agent_hub.latest_telemetry(server).await,
        Some(with_group)
    );
}

/// The flags are fixed when a stream opens (the route has no subscribe message, so the process
/// sections cannot be toggled within one stream): two streams of one server, read in turn for
/// several events and across a new sample, each keep following their OWN `includeProcesses`,
/// whichever opened first, and a stream that did not ask never picks up the sections of the
/// one that did.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn live_telemetry_streams_of_one_server_follow_their_own_include_processes_flag() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let mut without = open_sse(&built, Who::Owner, LIVE).await;
    let mut with = open_sse(&built, Who::Owner, LIVE_PROCESSES).await;
    let mut without_later = open_sse(&built, Who::Owner, LIVE).await;
    for round in 1..=3 {
        assert_no_process_data(
            &format!("without, round {round}"),
            &without.expect_event("an event", STEP).await,
        );
        assert_command_lines(
            &format!("with, round {round}"),
            &with.expect_event("an event", STEP).await,
            true,
        );
        assert_no_process_data(
            &format!("without (opened last), round {round}"),
            &without_later.expect_event("an event", STEP).await,
        );
    }
    // a new sample reaches both kinds of stream, each in its own shape
    let mut newer = fake_agent::sample_telemetry(server);
    newer.seq = 8;
    agent.send_telemetry(newer).await;
    for (name, stream, asked) in [("without", &mut without, false), ("with", &mut with, true)] {
        let event = within("an event with seq 8", Duration::from_secs(8), async {
            loop {
                let event = stream.expect_event("a telemetry event", STEP).await;
                if data_json(&event)["seq"] == 8 {
                    return event;
                }
            }
        })
        .await;
        let object = data_json(&event);
        assert_eq!(
            object.get("processEntries").is_some() && object.get("processGroups").is_some(),
            asked,
            "{name}: {event:?}"
        );
        assert_eq!(
            object.get("processEntries").is_some() || object.get("processGroups").is_some(),
            asked,
            "{name}: {event:?}"
        );
    }
}

/// The hub keeps ONE sample per server and every stream redacts for its own caller: a Viewer's
/// stream next to an Owner's, read in turn for several events, never lends one the other's
/// lines, whichever was opened first, and the sample in the hub is not changed by either.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn live_telemetry_redaction_is_per_stream_and_leaves_the_shared_sample_alone() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let mut viewer = open_sse(&built, Who::Viewer, LIVE_PROCESSES).await;
    let mut owner = open_sse(&built, Who::Owner, LIVE_PROCESSES).await;
    let mut manager = open_sse(&built, Who::Manager, LIVE_PROCESSES).await;
    let mut admin = open_sse(&built, Who::ClusterAdmin, LIVE_PROCESSES).await;
    for round in 1..=3 {
        for (name, stream, full) in [
            ("Viewer", &mut viewer, false),
            ("Owner", &mut owner, true),
            ("Manager", &mut manager, false),
            ("Admin", &mut admin, true),
        ] {
            let event = stream.expect_event("an event", STEP).await;
            assert_command_lines(&format!("{name}, round {round}"), &event, full);
        }
    }
    let shared = built
        .app
        .state
        .agent_hub
        .latest_telemetry(server)
        .await
        .expect("the hub holds the sample");
    assert_eq!(
        shared
            .process_entries
            .iter()
            .find(|p| p.pid == 4242)
            .map(|p| p.cmdline.as_str()),
        Some(fake_agent::SECRET_COMMAND_LINE),
        "a stream redacted the hub's shared sample"
    );
    assert_eq!(shared, fake_agent::sample_telemetry(server));
}

/// A demotion keeps the stream (membership is all it needs) but not the command lines: the tick
/// asks the role again, the stream of the demoted Admin goes on with redacted lines from its
/// next event, the Owner's stream is untouched, and a PROMOTED Viewer's stream stays redacted
/// (a stream never gains the lines it did not start with: a promotion shows at the next stream).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn live_telemetry_a_demoted_admin_loses_the_command_lines_at_the_next_tick() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut admin = open_sse(&built, Who::ClusterAdmin, LIVE_PROCESSES).await;
    let mut owner = open_sse(&built, Who::Owner, LIVE_PROCESSES).await;
    let mut viewer = open_sse(&built, Who::Viewer, LIVE_PROCESSES).await;
    assert_command_lines(
        "Admin before",
        &admin.expect_event("the first event", STEP).await,
        true,
    );
    owner.expect_event("the first event", STEP).await;
    viewer.expect_event("the first event", STEP).await;
    // a tick that finds the Admin still an Admin changes nothing
    tick_and_settle().await;
    assert!(sse_is_still_open(&mut admin).await);
    assert_command_lines(
        "Admin after a tick that kept the role",
        &admin.expect_event("an event", STEP).await,
        true,
    );
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "demote the admin, promote the viewer",
        &format!(
            "{}; UPDATE cluster_members SET role = 'Admin' WHERE user_id = '{}' AND cluster_id = '{}'",
            Revoke::DemoteToViewer.sql(fixture, "admin_user_id"),
            fixture.id("user_id"),
            fixture.id("cluster_id"),
        ),
    )
    .await;
    tick_and_settle().await;
    assert!(
        sse_is_still_open(&mut admin).await,
        "a demotion must not end the stream"
    );
    // events already in flight may still carry the lines: wait for the first redacted one,
    // after which EVERY event is redacted
    let mut redacted = None;
    for _ in 0..6 {
        let event = admin
            .expect_event("an event of the demoted Admin", STEP)
            .await;
        if !event.join("\n").contains(fake_agent::COMMAND_LINE_SECRET) {
            redacted = Some(event);
            break;
        }
    }
    assert_command_lines(
        "demoted Admin",
        &redacted.expect("the demoted Admin kept getting command lines after the tick"),
        false,
    );
    for _ in 0..2 {
        assert_command_lines(
            "demoted Admin, later",
            &admin.expect_event("an event", STEP).await,
            false,
        );
    }
    assert_command_lines(
        "Owner, untouched",
        &owner.expect_event("an event", STEP).await,
        true,
    );
    assert_command_lines(
        "promoted Viewer, same stream",
        &viewer.expect_event("an event", STEP).await,
        false,
    );
    // a NEW stream of the promoted Viewer and of the demoted Admin follows the roles of now
    assert_command_lines(
        "promoted Viewer, new stream",
        &open_sse(&built, Who::Viewer, LIVE_PROCESSES)
            .await
            .expect_event("the first event", STEP)
            .await,
        true,
    );
    assert_command_lines(
        "demoted Admin, new stream",
        &open_sse(&built, Who::ClusterAdmin, LIVE_PROCESSES)
            .await
            .expect_event("the first event", STEP)
            .await,
        false,
    );
}

// ---- the server sub-resource routes and the cluster of the path (VEZHA-145) -------------------
//
// `/api/clusters/{cluster_id}/servers/{server_id}/...` acts on the cluster that OWNS the server
// and refuses a path whose cluster is another one, answering exactly like an unknown server id
// of the same route (before membership and role are looked at, so the answer tells nothing about
// a server of a cluster the caller is no member of). Before, every route ignored the path.

/// An id no server has: what a path of the wrong cluster must be answered like.
const UNKNOWN_SERVER_ID: &str = "00000000-0000-4000-8000-00000000dead";

/// Ways to reach web-01 (cluster A) through a cluster that is NOT its own, as
/// `(who, the cluster of the path)`: callers who are members of both A and C (the Owner owns
/// both, the Admin, Manager and Viewer are members of both), members of A who are no members of
/// B, a platform admin, and paths that name no cluster at all. The Outsider is made an Admin of
/// B by [`make_the_outsider_an_admin_of_cluster_b`]: a member of B only.
const WRONG_PATHS: &[(Who, &str)] = &[
    (Who::Owner, "{empty_cluster_id}"),
    (Who::ClusterAdmin, "{empty_cluster_id}"),
    (Who::Manager, "{empty_cluster_id}"),
    (Who::Viewer, "{empty_cluster_id}"),
    (Who::Owner, "{other_cluster_id}"),
    (Who::ClusterAdmin, "{other_cluster_id}"),
    (Who::Outsider, "{other_cluster_id}"),
    (Who::Admin, "{other_cluster_id}"),
    (Who::Owner, "00000000-0000-4000-8000-00000000beef"),
    (Who::Owner, "not-a-uuid"),
];

/// Makes the Outsider (a member of nothing in the fixture) an Admin of cluster B: a caller who
/// is a member of B only.
async fn make_the_outsider_an_admin_of_cluster_b(built: &Built) {
    let fixture = built.fixture.as_ref().expect("a fixture");
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "path-cluster-setup")
        .await
        .expect("connect");
    client
        .execute(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ($1, $2, 'Admin')",
            &[
                &fixture.id("other_cluster_id"),
                &fixture.id("outsider_user_id"),
            ],
        )
        .await
        .expect("make the Outsider a member of B");
}

/// The headers of an answer that say something about the route (the date and a request id differ
/// between any two answers).
fn answer_headers(response: &HttpResponse) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = response
        .headers
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "date" | "x-request-id"))
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    headers
}

/// `got` is the answer of the route to an unknown server id, byte for byte: status, body and
/// headers (`unknown` is that answer, a 404, asked for the same route).
fn assert_answers_like_an_unknown_server(what: &str, got: &HttpResponse, unknown: &HttpResponse) {
    assert_eq!(
        unknown.status,
        StatusCode::NOT_FOUND,
        "{what}: the unknown server's own answer is a 404 (a body the route's extractor refused would make this test vacuous): {}",
        unknown.text()
    );
    assert_eq!(
        got.status,
        unknown.status,
        "{what}: status ({})",
        got.text()
    );
    assert_eq!(got.body, unknown.body, "{what}: body");
    assert_eq!(
        answer_headers(got),
        answer_headers(unknown),
        "{what}: headers"
    );
}

/// The handshake of a tunnel as a refusal (a plain HTTP answer), `who` None = anonymous.
async fn refused_handshake(built: &Built, who: Option<Who>, template: &str) -> HttpResponse {
    let addr = built.socket().await.addr();
    let headers = match who {
        Some(who) => auth(built, who),
        None => vec![("x-forwarded-for".to_string(), next_client_ip())],
    };
    match ws_connect(addr, &resolve(built, template), &headers).await {
        WsOutcome::Refused(response) => response,
        WsOutcome::Open(..) => panic!("{template}: the handshake was not refused"),
    }
}

/// What the agent of web-01 was told to do since `mark`: a command or tunnel bytes.
fn agent_was_told_since(built: &Built, mark: usize) -> usize {
    built
        .agent
        .as_ref()
        .expect("a fake agent")
        .received_since(mark)
        .iter()
        .filter(|r| {
            matches!(
                r,
                Received::Command { .. } | Received::TerminalData { .. } | Received::VncData { .. }
            )
        })
        .count()
}

/// The audit rows of `actions` under any cluster.
async fn audit_rows_of(built: &Built, actions: &str) -> String {
    scalar(
        built,
        &format!("SELECT count(*)::text FROM audit_log WHERE action IN ({actions})"),
    )
    .await
}

/// One of the three tunnels of web-01 through every wrong cluster: refused like an unknown
/// server, nothing audited, nothing started; the right path opens and audits under cluster A.
async fn assert_tunnel_follows_the_cluster_of_the_server(
    route: &str,
    start_cmd: i32,
    missing_token_code: &str,
    open_row: &str,
    close_row: &str,
) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    make_the_outsider_an_admin_of_cluster_b(&built).await;
    let actions = format!("'{open_row}', '{close_row}'");
    let unknown = refused_handshake(
        &built,
        Some(Who::Owner),
        &route.replace("{server_id}", UNKNOWN_SERVER_ID),
    )
    .await;
    let mark = built.agent.as_ref().unwrap().mark();
    for (who, cluster) in WRONG_PATHS {
        let path = route.replace("{cluster_id}", cluster);
        let got = refused_handshake(&built, Some(*who), &path).await;
        assert_answers_like_an_unknown_server(
            &format!("{route} as {} through {cluster}", who.short()),
            &got,
            &unknown,
        );
    }
    // sign-in is decided first, as before: an anonymous caller is told to sign in
    let anonymous = refused_handshake(
        &built,
        None,
        &route.replace("{cluster_id}", "{other_cluster_id}"),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(code_of(&anonymous).as_deref(), Some(missing_token_code));
    // a member of B only, through the RIGHT path, is no member of A: the membership answer of
    // every server route (the authorisation is the server's own cluster's)
    let b_only = refused_handshake(&built, Some(Who::Outsider), route).await;
    assert_eq!(b_only.status, StatusCode::FORBIDDEN);
    assert_eq!(code_of(&b_only).as_deref(), Some("0x00030022"));
    // nothing was started on the agent and nothing was audited, anywhere
    assert_eq!(agent_was_told_since(&built, mark), 0, "{route}");
    assert_eq!(audit_rows_of(&built, &actions).await, "0", "{route}");

    // the right path opens, and its rows go to the cluster that owns the server
    let (mut ws, session) = open_tunnel(&built, Who::ClusterAdmin, route, start_cmd).await;
    if open_row == "TerminalOpen" {
        ws.send_binary(b"id\r").await;
        agent_got(
            &built,
            "the typed line",
            0,
            terminal_data(&session, b"id\r".to_vec(), 1),
        )
        .await;
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand' AND cluster_id = '{cluster_id}'",
            "1",
        )
        .await;
    }
    wait_for_count(
        &built,
        &format!(
            "SELECT count(*)::text FROM audit_log WHERE action = '{open_row}' AND cluster_id = '{{cluster_id}}'"
        ),
        "1",
    )
    .await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        &format!(
            "SELECT count(*)::text FROM audit_log WHERE action = '{close_row}' AND cluster_id = '{{cluster_id}}'"
        ),
        "1",
    )
    .await;
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE resource_type = 'Server' AND resource_id = '{server_id}' \
             AND cluster_id IN ('{other_cluster_id}', '{empty_cluster_id}')"
        )
        .await,
        "0",
        "{route}: nothing under B or C"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_follows_the_cluster_of_the_server_not_the_one_of_the_path() {
    assert_tunnel_follows_the_cluster_of_the_server(
        TERMINAL,
        8,
        "0x000B0001",
        "TerminalOpen",
        "TerminalClose",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_vnc_follows_the_cluster_of_the_server_not_the_one_of_the_path() {
    assert_tunnel_follows_the_cluster_of_the_server(VNC, 3, "0x000B0002", "VncOpen", "VncClose")
        .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_docker_exec_follows_the_cluster_of_the_server_not_the_one_of_the_path() {
    assert_tunnel_follows_the_cluster_of_the_server(
        CONTAINER_EXEC,
        16,
        "0x000B0003",
        "DockerExecOpen",
        "DockerExecClose",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_control_through_the_path_of_another_cluster_is_refused_like_an_unknown_server() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    make_the_outsider_an_admin_of_cluster_b(&built).await;
    let unknown = call(
        &built,
        Some(Who::Owner),
        "POST",
        &CONTAINER_RESTART.replace("{server_id}", UNKNOWN_SERVER_ID),
        None,
    )
    .await;
    let mark = built.agent.as_ref().unwrap().mark();
    for (who, cluster) in WRONG_PATHS {
        let path = CONTAINER_RESTART.replace("{cluster_id}", cluster);
        let got = call(&built, Some(*who), "POST", &path, None).await;
        assert_answers_like_an_unknown_server(
            &format!("restart as {} through {cluster}", who.short()),
            &got,
            &unknown,
        );
    }
    // nothing reached the agent and nothing was audited
    assert_eq!(agent_was_told_since(&built, mark), 0);
    assert_eq!(
        audit_rows_of(
            &built,
            "'ContainerRestart', 'ContainerStart', 'ContainerStop'"
        )
        .await,
        "0"
    );
    // a member of B only, through the right path, is no member of A (403, not the unknown answer)
    let b_only = call(&built, Some(Who::Outsider), "POST", CONTAINER_RESTART, None).await;
    assert_eq!(b_only.status, StatusCode::FORBIDDEN);
    assert_eq!(code_of(&b_only).as_deref(), Some("0x00030022"));
    // the right path is unchanged: it acts, and the row goes under the cluster of the server
    let response = call(&built, Some(Who::Manager), "POST", CONTAINER_RESTART, None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(agent_was_told_since(&built, mark), 1);
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'ContainerRestart' AND cluster_id = '{cluster_id}'"
        )
        .await,
        "1"
    );
}

/// Every route of the family with a body its extractor takes, as `(method, route, body)`: the
/// matrix below asks each one for web-01 through the path of another cluster. The WebSocket
/// tunnels have their own tests above.
const SERVER_ROUTES: &[(&str, &str, Option<&str>)] = &[
    ("GET", "", None),
    ("PUT", "", Some(r#"{"name":"renamed"}"#)),
    ("DELETE", "", None),
    ("PUT", "/pause", Some(r#"{"platformPaused":true}"#)),
    ("POST", "/upgrade", None),
    ("POST", "/reconnect-otp", None),
    ("GET", "/license-assignments", None),
    (
        "POST",
        "/license-assignments",
        Some(r#"{"licenseId":"00000000-0000-4000-8000-00000000cafe"}"#),
    ),
    ("GET", "/license-log", None),
    ("GET", "/metrics-range", None),
    ("GET", "/historical-metrics", None),
    ("GET", "/historical-metrics-stream", None),
    ("GET", "/live-telemetry", None),
    ("GET", "/services", None),
    ("POST", "/services/nginx.service/restart", None),
    ("GET", "/docker/containers", None),
    ("POST", "/docker/containers/c0ffee0123/restart", None),
    ("GET", "/docker/containers/c0ffee0123/logs", None),
    ("POST", "/docker/images/prune", None),
    ("POST", "/web-stats/forensic-report", Some("{}")),
    ("GET", "/web-stats/forensic-report/r1", None),
    ("DELETE", "/web-stats/forensic-report/r1", None),
    ("GET", "/web-stats/forensic-report/r1/chunk", None),
    ("GET", "/integrity/watches", None),
    ("POST", "/integrity/watches", Some(r#"{"path":"/etc"}"#)),
    ("GET", "/integrity/watches/w1", None),
    ("PUT", "/integrity/watches/w1", Some(r#"{"path":"/etc"}"#)),
    ("DELETE", "/integrity/watches/w1", None),
    ("POST", "/integrity/watches/w1/reset-baseline", None),
    ("GET", "/integrity/watches/w1/snapshots", None),
    ("POST", "/integrity/watches/w1/snapshots/run-now", None),
    (
        "POST",
        "/integrity/watches/w1/diff",
        Some(r#"{"fromTs":"a","toTs":"b"}"#),
    ),
    ("GET", "/integrity/watches/w1/diff/r1", None),
    ("DELETE", "/integrity/watches/w1/diff/r1", None),
    ("GET", "/integrity/watches/w1/diff/r1/chunk", None),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_server_route_through_the_path_of_another_cluster_is_refused_like_an_unknown_server()
{
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    make_the_outsider_an_admin_of_cluster_b(&built).await;
    let state_of_the_world = "SELECT (SELECT count(*) FROM servers)::text || '/' \
        || (SELECT name FROM servers WHERE id = '{server_id}') || '/' \
        || (SELECT platform_paused::text FROM servers WHERE id = '{server_id}') || '/' \
        || (SELECT count(*) FROM server_license_assignments)::text || '/' \
        || (SELECT count(*) FROM otps)::text || '/' \
        || (SELECT count(*) FROM server_reconnect_otps)::text || '/' \
        || (SELECT count(*) FROM audit_log)::text";
    let before = scalar(&built, state_of_the_world).await;
    let mark = built.agent.as_ref().unwrap().mark();
    for (method, suffix, body) in SERVER_ROUTES {
        let route = format!("/api/clusters/{{cluster_id}}/servers/{{server_id}}{suffix}");
        let unknown = call(
            &built,
            Some(Who::Owner),
            method,
            &route.replace("{server_id}", UNKNOWN_SERVER_ID),
            *body,
        )
        .await;
        // a caller who is a member of both clusters, a caller who is a member of B only, and the
        // platform admin, each through the path of the wrong cluster
        for (who, cluster) in [
            (Who::Owner, "{empty_cluster_id}"),
            (Who::ClusterAdmin, "{other_cluster_id}"),
            (Who::Outsider, "{other_cluster_id}"),
            (Who::Admin, "{other_cluster_id}"),
            (Who::Owner, "not-a-uuid"),
        ] {
            let path = route.replace("{cluster_id}", cluster);
            let got = call(&built, Some(who), method, &path, *body).await;
            assert_answers_like_an_unknown_server(
                &format!("{method} {route} as {} through {cluster}", who.short()),
                &got,
                &unknown,
            );
        }
    }
    // nothing was changed, minted, audited or sent to the agent by any of them
    assert_eq!(scalar(&built, state_of_the_world).await, before);
    assert_eq!(agent_was_told_since(&built, mark), 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn read_routes_keep_their_answers_on_the_right_path_and_refuse_every_other() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    make_the_outsider_an_admin_of_cluster_b(&built).await;
    for route in [
        SERVICES,
        CONTAINERS,
        "/api/clusters/{cluster_id}/servers/{server_id}",
    ] {
        // the right path is what it was: 200 for a member
        let response = call(&built, Some(Who::Viewer), "GET", route, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{route}: {}",
            response.text()
        );
        // a member of B only has no access to A's server through A's path either (the
        // membership answer: the authorisation is the server's own cluster's)
        let b_only = call(&built, Some(Who::Outsider), "GET", route, None).await;
        assert_eq!(b_only.status, StatusCode::FORBIDDEN, "{route}");
        // and through B's path the unknown answer, with no sign that the server exists
        let unknown = call(
            &built,
            Some(Who::Outsider),
            "GET",
            &route.replace("{server_id}", UNKNOWN_SERVER_ID),
            None,
        )
        .await;
        let through_b = call(
            &built,
            Some(Who::Outsider),
            "GET",
            &route.replace("{cluster_id}", "{other_cluster_id}"),
            None,
        )
        .await;
        assert_answers_like_an_unknown_server(
            &format!("{route} as a member of B only through B"),
            &through_b,
            &unknown,
        );
    }
}

/// VEZHA-145 QA: the path cluster is compared as a UUID, not as text (an upper-case spelling of
/// the owner is the owner), and the spellings that are no UUID of the owner, or the id of the
/// server itself where a cluster id belongs, are answered like an unknown server.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_path_cluster_is_compared_as_a_uuid_and_other_spellings_are_refused() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    make_the_outsider_an_admin_of_cluster_b(&built).await;
    let cluster = built
        .fixture
        .as_ref()
        .expect("a fixture")
        .id("cluster_id")
        .to_string();
    for suffix in ["", "/services", "/docker/containers"] {
        // no existence oracle: a member of B only, asking through B's own path, gets the same
        // answer for web-01 (a server of A) as for a server id nobody has
        let through_b =
            |server: &str| format!("/api/clusters/{{other_cluster_id}}/servers/{server}{suffix}");
        let of_a = call(
            &built,
            Some(Who::Outsider),
            "GET",
            &through_b("{server_id}"),
            None,
        )
        .await;
        let nobody = call(
            &built,
            Some(Who::Outsider),
            "GET",
            &through_b(UNKNOWN_SERVER_ID),
            None,
        )
        .await;
        assert_answers_like_an_unknown_server(
            &format!("a member of B only, B's path, web-01{suffix}"),
            &of_a,
            &nobody,
        );
        let route = format!("/api/clusters/{{cluster_id}}/servers/{{server_id}}{suffix}");
        let right = call(&built, Some(Who::Viewer), "GET", &route, None).await;
        assert_eq!(right.status, StatusCode::OK, "{route}: {}", right.text());
        let upper = call(
            &built,
            Some(Who::Viewer),
            "GET",
            &route.replace("{cluster_id}", &cluster.to_uppercase()),
            None,
        )
        .await;
        assert_eq!(upper.status, StatusCode::OK, "{route} upper-case");
        assert_eq!(upper.body, right.body, "{route} upper-case: body");
        let unknown = call(
            &built,
            Some(Who::Viewer),
            "GET",
            &route.replace("{server_id}", UNKNOWN_SERVER_ID),
            None,
        )
        .await;
        for spelled in [
            format!("{cluster}%20"),
            format!("%20{cluster}"),
            "{server_id}".to_string(),
        ] {
            let got = call(
                &built,
                Some(Who::Viewer),
                "GET",
                &route.replace("{cluster_id}", &spelled),
                None,
            )
            .await;
            assert_answers_like_an_unknown_server(
                &format!("{route} through {spelled}"),
                &got,
                &unknown,
            );
        }
    }
}

#[test]
fn the_path_cluster_owns_the_server_only_when_it_is_the_same_uuid() {
    let owner = Uuid::new_v4();
    assert!(super::path_cluster_owns_server(&owner.to_string(), owner));
    assert!(super::path_cluster_owns_server(
        &owner.to_string().to_uppercase(),
        owner
    ));
    for other in [
        Uuid::new_v4().to_string(),
        Uuid::nil().to_string(),
        "not-a-uuid".to_string(),
        String::new(),
        format!("{owner} "),
    ] {
        assert!(!super::path_cluster_owns_server(&other, owner), "{other:?}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnels_refuse_a_paused_or_unlicensed_server_before_any_session_or_audit_row() {
    // VEZHA-146 (an orchestrator default pending owner veto, TESTING.md): the terminal, VNC and
    // docker exec of a server that is paused (403 0x000B000F) or has no licence in force (403
    // 0x000B0010) are refused at the handshake, nothing is started and no open row is written.
    // The ORIGINAL pin of this test (VEZHA-48) was the opposite: the paused, unlicensed db-01
    // got a working terminal.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    // db-01 is paused, ingest mode Ignore and has no licence assignment at all
    let paused = scalar(
        &built,
        "SELECT platform_paused::text FROM servers WHERE id = '{db_server_id}'",
    )
    .await;
    let assignments = scalar(
        &built,
        "SELECT count(*)::text FROM server_license_assignments WHERE server_id = '{db_server_id}'",
    )
    .await;
    assert_eq!((paused.as_str(), assignments.as_str()), ("true", "0"));
    let other = connect_db_server_agent(&built).await;
    let mark = other.mark();
    let addr = built.socket().await.addr();
    let db_server = built.fixture.as_ref().unwrap().id("db_server_id");
    let set_paused = |paused: bool| {
        let built = &built;
        async move {
            run_sql(
                built,
                "db-01 paused flag",
                &format!("UPDATE servers SET platform_paused = {paused} WHERE id = '{db_server}'"),
            )
            .await;
        }
    };
    // every caller the role gate lets in, the platform admin included, is refused by the
    // gate, on each of the three routes, with no audit open row
    let routes = [
        (
            "/api/clusters/{cluster_id}/servers/{db_server_id}/terminal",
            "TerminalOpen",
        ),
        (
            "/api/clusters/{cluster_id}/servers/{db_server_id}/vnc",
            "VncOpen",
        ),
        (
            "/api/clusters/{cluster_id}/servers/{db_server_id}/docker/containers/c0ffee0123/exec",
            "DockerExecOpen",
        ),
    ];
    let expect_refused = |expected: &'static str| {
        let built = &built;
        async move {
            for who in [Who::Owner, Who::ClusterAdmin, Who::Admin] {
                for (path, action) in routes {
                    let outcome = ws_connect(addr, &resolve(built, path), &auth(built, who)).await;
                    let WsOutcome::Refused(response) = outcome else {
                        panic!("{path}: {who:?} opened a session on a server that must refuse it");
                    };
                    assert_eq!(response.status, StatusCode::FORBIDDEN, "{path} {who:?}");
                    assert_eq!(
                        super::characterization::code_of(&response).as_deref(),
                        Some(expected),
                        "{path} {who:?}"
                    );
                    let rows = scalar(
                        built,
                        &format!(
                            "SELECT count(*)::text FROM audit_log WHERE action = '{action}' \
                             AND resource_id = '{{db_server_id}}'"
                        ),
                    )
                    .await;
                    assert_eq!(rows, "0", "{path}: an audit open row for a refused attempt");
                }
            }
        }
    };
    // paused AND unlicensed: the paused refusal is the one answered
    expect_refused("0x000B000F").await;
    // unpaused, still no licence
    set_paused(false).await;
    expect_refused("0x000B0010").await;
    // licensed but paused: refused as paused
    license_db_server(&built).await;
    set_paused(true).await;
    expect_refused("0x000B000F").await;
    // licensed and unpaused: the terminal works as it always did
    set_paused(false).await;
    let outcome = ws_connect(
        addr,
        &resolve(
            &built,
            "/api/clusters/{cluster_id}/servers/{db_server_id}/terminal",
        ),
        &auth(&built, Who::Owner),
    )
    .await;
    let WsOutcome::Open(mut ws, _) = outcome else {
        panic!("the terminal of a licensed, unpaused server was refused");
    };
    let session = other.session_of(8, mark).await;
    ws.send_binary(b"id\r").await;
    within("the bytes at the db-01 agent", STEP, async {
        loop {
            if other.received_since(mark).iter().any(|r| {
                matches!(r, Received::TerminalData { session_id, data, .. } if *session_id == session && data == b"id\r")
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// db-01 made fit for a remote-control session (VEZHA-146): unpaused and holding the spare
/// licence (360, in force since 2020). A test that opens a tunnel on db-01 calls it first.
async fn license_db_server(built: &Built) {
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        built,
        "db-01 licensed and unpaused",
        &format!(
            "UPDATE servers SET platform_paused = false WHERE id = '{server}'; \
             INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             VALUES (gen_random_uuid(), '{server}', '{license}', DATE '2020-01-01')",
            server = fixture.id("db_server_id"),
            license = fixture.id("spare_license_id"),
        ),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_an_oversized_agent_message_tears_the_agent_connection_down() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    // tonic's default limit for a message the SERVER decodes is 4 MiB: one agent
    // message above it is a stream error, the agent is deregistered and the
    // browser's socket closes with the stream (it was left open on a dead tunnel
    // until VEZHA-199)
    agent
        .send_terminal(&session, &vec![b'x'; 5 * 1024 * 1024], 1)
        .await;
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    within(
        "the hub to deregister the agent after the oversized message",
        STEP,
        async {
            while hub.is_online(server).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
    let end = ws
        .expect_end("the session to end with the agent's stream", STEP)
        .await;
    assert!(
        matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_)),
        "{end:?}"
    );
}

// ---- vnc --------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_vnc_relays_opaque_bytes_unchanged_in_both_directions() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, VNC, 3).await;

    // client -> agent: binary frames are VncData action 2 (input), unchanged; an
    // RFB handshake, a pointer event and a frame-sized blob
    let rfb_version = b"RFB 003.008\n".to_vec();
    let pointer_event = vec![5u8, 1, 0x01, 0x2c, 0x00, 0xc8];
    for payload in [rfb_version, pointer_event, all_bytes(), pattern(200_000)] {
        ws.send_binary(&payload).await;
        agent_got(
            &built,
            "VNC input at the agent",
            0,
            vnc_data(&session, payload, 2),
        )
        .await;
    }
    // a text frame is forwarded as input too (VNC has no resize special case),
    // and so is JSON that would be a resize on the terminal
    ws.send_text("plain text").await;
    agent_got(
        &built,
        "text as VNC input",
        0,
        vnc_data(&session, b"plain text".to_vec(), 2),
    )
    .await;
    let resize = r#"{"action":"resize","cols":1,"rows":1}"#;
    let mark = agent.mark();
    ws.send_text(resize).await;
    agent_got(
        &built,
        "resize JSON as VNC input",
        mark,
        vnc_data(&session, resize.as_bytes().to_vec(), 2),
    )
    .await;
    let mark = agent.mark();
    ws.send_binary(resize.as_bytes()).await;
    agent_got(
        &built,
        "binary resize JSON as VNC input",
        mark,
        vnc_data(&session, resize.as_bytes().to_vec(), 2),
    )
    .await;

    // agent -> client: frames of every size and content, unchanged, as binary
    for (frame, action) in [
        (all_bytes(), 1),
        (pattern(150_000), 1),
        (vec![0u8; 4], 3),
        (b"Capture error: x".to_vec(), 5),
    ] {
        agent.send_vnc(&session, &frame, action).await;
        assert_eq!(expect_binary(&mut ws, "a VNC frame").await, frame);
    }
    assert!(ping_barrier(&mut ws).await.is_empty());
    // VNC_ACTION_STOPPED = 4 (VEZHA-147): the agent ended the session; it used to be relayed as an
    // empty frame with the socket left open, now the socket closes with a normal close frame
    agent.send_vnc(&session, b"", 4).await;
    let end = ws
        .expect_end("the VNC session to close after the stopped frame", STEP)
        .await;
    assert!(matches!(end, WsEvent::Close(Some((1000, _)))), "{end:?}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_vnc_client_close_stops_the_session_and_another_agents_frames_are_dropped() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, VNC, 3).await;
    let other = connect_db_server_agent(&built).await;
    let wrong_before = wrong_server_tunnel_frames(&built);
    other.send_vnc(&session, b"INJECTED FRAME", 1).await;
    // the barrier of `tunnel_terminal_drops_data_for_another_session_or_from_another_agent`
    the_other_agents_tunnel_frame_was_handled_and_dropped(&built, &other, wrong_before).await;
    built
        .agent
        .as_ref()
        .unwrap()
        .send_vnc(&session, b"real frame", 1)
        .await;
    assert_eq!(
        expect_binary(&mut ws, "the real frame").await,
        b"real frame".to_vec()
    );

    let mark = built.agent.as_ref().unwrap().mark();
    ws.send_close(1000, "bye").await;
    let stopped = agent_got(&built, "StopVnc", mark, |r| match r {
        Received::Command {
            command_type: 4,
            params,
            ..
        } => params.get("session_id").cloned(),
        _ => None,
    })
    .await;
    assert_eq!(stopped, session);
    assert_one_local_stop(&built, mark, 4, &session).await;
}

// ---- docker exec ------------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_docker_exec_relays_bytes_like_a_terminal_and_names_the_container() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let (mut ws, session) = open_tunnel(&built, Who::Owner, CONTAINER_EXEC, 16).await;
    let params = agent_got(&built, "the exec start command", mark, |r| match r {
        Received::Command {
            command_type: 16,
            params,
            ..
        } => Some(params.clone()),
        _ => None,
    })
    .await;
    assert_eq!(
        params.get("container_id").map(String::as_str),
        Some("c0ffee0123")
    );
    assert_eq!(params.get("session_id"), Some(&session));

    // the exec session rides the TERMINAL data path: action 1 for bytes, action 2
    // for a resize, and the bytes are unchanged
    ws.send_binary(&all_bytes()).await;
    agent_got(
        &built,
        "exec input",
        0,
        terminal_data(&session, all_bytes(), 1),
    )
    .await;
    let resize = r#"{"action":"resize","cols":90,"rows":30}"#;
    ws.send_text(resize).await;
    agent_got(
        &built,
        "exec resize",
        0,
        terminal_data(&session, resize.as_bytes().to_vec(), 2),
    )
    .await;
    agent.send_terminal(&session, &all_bytes(), 1).await;
    assert_eq!(expect_binary(&mut ws, "exec output").await, all_bytes());

    let stop_mark = agent.mark();
    ws.send_close(1000, "bye").await;
    let stopped = agent_got(&built, "the exec stop command", stop_mark, |r| match r {
        Received::Command {
            command_type: 17,
            params,
            ..
        } => params.get("session_id").cloned(),
        _ => None,
    })
    .await;
    assert_eq!(stopped, session);
    assert_one_local_stop(&built, stop_mark, 17, &session).await;
    // no TERMINAL audit trail (typed bytes included); since VEZHA-217 (policy of VEZHA-142) the
    // session itself leaves one open and one close row, metadata only (the container id)
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action IN ('DockerExecOpen', 'DockerExecClose')",
        "2",
    )
    .await;
    assert_eq!(scalar(&built, "SELECT count(*)::text FROM audit_log WHERE action LIKE 'Terminal%' OR action LIKE 'Exec%'").await, "0");
}

// ---- VEZHA-241 QA: a browser that stops reading ----------------------------------------------

/// Through the real route, the real relay loop, a real socket and the real ingress: the browser
/// opens a tunnel of this kind and then reads NOTHING while the agent floods it. The kernel
/// buffers and the 8 MiB channel of the tunnel fill, the stream task of the agent waits for room,
/// and at the bound (lowered to 1.5 s here) the hub closes that tunnel and queues the stop of its
/// kind to the agent: exactly one, however the relay ends (the relay sends none of its own,
/// because the hub set the flag of its guard before it closed the channel). The agent's stream
/// went on (its telemetry arrives behind the flood), the browser that reads again gets what was
/// queued and then the end of its socket, and the same agent opens a new tunnel of the same kind.
async fn a_browser_that_stops_reading_loses_its_tunnel_at_the_bound_and_its_session_is_stopped_once(
    template: &str,
    start_cmd: i32,
    stop_cmd: i32,
    vnc: bool,
) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_tunnel_send_timeout(Duration::from_millis(1500));
    let agent = built.agent.as_ref().expect("a fake agent");
    let (mut ws, session) = open_tunnel(&built, Who::Owner, template, start_cmd).await;
    let mark = agent.mark();
    let stop_seen = || {
        agent.received_since(mark).iter().any(|r| match r {
            Received::Command {
                command_type,
                params,
                ..
            } => {
                *command_type == stop_cmd
                    && params.get("session_id").map(String::as_str) == Some(session.as_str())
            }
            _ => false,
        })
    };
    // flood, in batches, until the hub has stopped the session (the bound passed on a full
    // channel): the number of frames that fill the kernel buffers is not known, the stop is
    let frame = vec![b'y'; 4096];
    within(
        "the flood to stall the tunnel and the hub to close it",
        Duration::from_secs(120),
        async {
            for _ in 0..600 {
                for _ in 0..512 {
                    if vnc {
                        agent.send_vnc(&session, &frame, 1).await;
                    } else {
                        agent.send_terminal(&session, &frame, 1).await;
                    }
                }
                if stop_seen() {
                    return;
                }
            }
            panic!("1.2 GB of frames did not stall a browser that reads nothing");
        },
    )
    .await;
    // the agent's stream went on: its telemetry behind the flood is stored
    let mut sample = fake_agent::sample_telemetry(server);
    sample.seq = 777;
    agent.send_telemetry(sample).await;
    wait_for_telemetry_seq(&hub, server, 777).await;
    assert_eq!(
        hub.tunnel_count().await,
        0,
        "the tunnel is still registered"
    );
    // the browser reads again: what was queued, then the end of its socket
    let end = ws
        .expect_end(
            "the end of the closed tunnel's socket",
            Duration::from_secs(60),
        )
        .await;
    eprintln!("the browser of the closed {template} tunnel saw: {end:?}");
    // the stop went out once, and the relay that ended sent no second one of its own
    assert_one_local_stop(&built, mark, stop_cmd, &session).await;
    // the same agent opens a new tunnel of that kind and it relays
    let (mut ws2, session2) = open_tunnel(&built, Who::Owner, template, start_cmd).await;
    if vnc {
        agent.send_vnc(&session2, b"alive", 1).await;
    } else {
        agent.send_terminal(&session2, b"alive", 1).await;
    }
    assert_eq!(
        expect_binary(&mut ws2, "a frame of the new tunnel").await,
        b"alive"
    );
    assert_eq!(hub.tunnel_count().await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_terminal_whose_browser_stops_reading_is_closed_at_the_bound_and_stopped_once() {
    a_browser_that_stops_reading_loses_its_tunnel_at_the_bound_and_its_session_is_stopped_once(
        TERMINAL_PATH,
        8,
        9,
        false,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_vnc_whose_browser_stops_reading_is_closed_at_the_bound_and_stopped_once() {
    a_browser_that_stops_reading_loses_its_tunnel_at_the_bound_and_its_session_is_stopped_once(
        VNC, 3, 4, true,
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_docker_exec_whose_browser_stops_reading_is_closed_at_the_bound_and_stopped_once() {
    a_browser_that_stops_reading_loses_its_tunnel_at_the_bound_and_its_session_is_stopped_once(
        CONTAINER_EXEC,
        16,
        17,
        false,
    )
    .await;
}

/// Through the real route and a real socket: a browser that keeps reading while the agent floods it
/// (more frames than the channel and the kernel buffers hold, so the stream task of the agent waits
/// for room along the way) gets every frame once and in order, keeps its tunnel under the DEFAULT
/// bound and is sent no stop.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_terminal_browser_that_keeps_reading_gets_every_frame_once_in_order_and_keeps_its_tunnel()
{
    const FRAMES: u32 = 6000;
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let hub = built.app.state.agent_hub.clone();
    let agent = built.agent.as_ref().expect("a fake agent");
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mark = agent.mark();
    let flood = async {
        for n in 0..FRAMES {
            let mut frame = vec![b'y'; 4096];
            frame[..4].copy_from_slice(&n.to_be_bytes());
            agent.send_terminal(&session, &frame, 1).await;
        }
    };
    let reader = async {
        for n in 0..FRAMES {
            let frame = expect_binary(&mut ws, "a flooded frame").await;
            assert_eq!(
                u32::from_be_bytes(frame[..4].try_into().unwrap()),
                n,
                "a frame came out of order, twice, or not at all"
            );
        }
    };
    tokio::join!(flood, reader);
    assert_eq!(hub.tunnel_count().await, 1, "a reading browser was cut off");
    assert!(
        !agent.received_since(mark).iter().any(|r| matches!(
            r,
            Received::Command {
                command_type: 9,
                ..
            }
        )),
        "the hub stopped the session of a browser that was reading"
    );
}

/// THE REPRO OF D1 (VEZHA-241 QA, branch `vezha241-qa-repro`, commit 0b455fd), a known failure of the
/// dev tip that passes with the fix of the TL review. The frame that waits for room is released not
/// when the browser reads but when the kernel send buffer of the relay's socket has drained far
/// enough to signal "writable" again (Linux wakes a writer only when about half of the queued bytes
/// are gone), so against a steady reader of a few hundred KB/s the wait for ONE frame lasted longer
/// than the bound and the hub closed the tunnel (and killed the shell) of a browser that was
/// reading all the time. The fix is `TCP_NOTSENT_LOWAT` on the browser sockets (`browser_socket.rs`:
/// the socket is writable again as soon as its UNSENT backlog is small); the plain-tier tests of
/// `tunnel_relay_tests.rs` pin it at 30, 50 and 100 frames a second with the production bound.
///
/// The policy side of the same route: a browser that reads SLOWLY but steadily (about 200 frames a
/// second, a full channel the whole time) is not stalled. 6000 frames of 4 KiB are flooded at it
/// (more than the channel and the kernel buffers hold, so the stream task of the agent waits for
/// room all along); its tunnel is never cut off, no stop is sent, and every frame arrives once and
/// in order. The bound is lowered to 6 s (`SEND_BOUND`) and the slow reading is 3000 frames of 5 ms sleeps (15 s at
/// the least), so it is two and a half bounds (it was five before VEZHA-36 O6e: 1500 frames against 1.5 s). That
/// slice raised the bound from 1.5 s because under load the test failed (one run in five at 2 cpus; 10 of 10 at
/// 1 cpu under six busy loops). The whole pipeline (the fake agent's flood, the hub, the relay, the WebSocket
/// server and client, this reader) runs on ONE current-thread runtime, so on a starved runner the wait of the hub
/// for ONE free slot of the full channel can cross a wall-clock bound that is tuned for an idle host, although no
/// single stall nears it (measured: the cut came at frame 209 to 1595 after 11 to 50 s, the largest gap between two
/// frames 0.2 to 0.8 s). At 1 cpu with six busy loops: 0 of 10 green at 1.5 s, 30 of 40 at 3 s, 40 of 40 at 6 s with
/// the longer slow part. The hub is right to cut a consumer that frees no slot within the bound; the bound of the
/// TEST is what moved, and the slow part with it, so that the channel is still full for several bounds.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_terminal_browser_that_reads_slowly_but_steadily_keeps_its_tunnel_under_a_flood() {
    const FRAMES: u32 = 6000;
    const SLOWLY: u32 = 3000;
    const SEND_BOUND: Duration = Duration::from_millis(6000);
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let hub = built.app.state.agent_hub.clone();
    hub.set_tunnel_send_timeout(SEND_BOUND);
    let agent = built.agent.as_ref().expect("a fake agent");
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let mark = agent.mark();
    let flood = async {
        for n in 0..FRAMES {
            let mut frame = vec![b'y'; 4096];
            frame[..4].copy_from_slice(&n.to_be_bytes());
            agent.send_terminal(&session, &frame, 1).await;
        }
    };
    let reader = async {
        let started = std::time::Instant::now();
        for n in 0..FRAMES {
            let frame = match loop {
                match ws.next_event(STEP).await {
                    Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
                    event => break event,
                }
            } {
                Some(WsEvent::Binary(frame)) => frame,
                other => {
                    let stops = agent
                        .received_since(mark)
                        .iter()
                        .filter(|r| {
                            matches!(
                                r,
                                Received::Command {
                                    command_type: 9,
                                    ..
                                }
                            )
                        })
                        .count();
                    panic!(
                        "the socket ended at frame {n} of {FRAMES} after {:?}: {other:?}; \
                         tunnels in the hub {}, stops sent to the agent {stops}",
                        started.elapsed(),
                        hub.tunnel_count().await
                    );
                }
            };
            assert_eq!(
                u32::from_be_bytes(frame[..4].try_into().unwrap()),
                n,
                "a frame came out of order, twice, or not at all"
            );
            if n < SLOWLY {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        started.elapsed()
    };
    let (_, took) = tokio::join!(flood, reader);
    assert!(
        took >= Duration::from_secs(5),
        "the slow part of the read took {took:?}: the channel was not full for several bounds"
    );
    assert_eq!(hub.tunnel_count().await, 1, "a slow reader was cut off");
    assert!(
        !agent.received_since(mark).iter().any(|r| matches!(
            r,
            Received::Command {
                command_type: 9,
                ..
            }
        )),
        "the hub stopped the session of a browser that was reading"
    );
}

// ---- tunnels to an agent on ANOTHER node (the NATS relay) -------------------

/// Opens a tunnel against an app whose agent is NOT in this node's hub but NATS
/// is configured (the NATS stub), waits for the start message and returns the
/// socket, the session id and the start message.
async fn open_nats_tunnel(
    built: &Built,
    template: &str,
    start_kind: &str,
) -> (WsClient, String, super::nats_stub::Published) {
    open_nats_tunnel_excluding(built, template, start_kind, &[]).await
}

/// [`open_nats_tunnel`] for a test that opens more than one tunnel of the same kind: the start
/// messages of the sessions in `known` (opened before) are not taken for this one's.
async fn open_nats_tunnel_excluding(
    built: &Built,
    template: &str,
    start_kind: &str,
    known: &[&str],
) -> (WsClient, String, super::nats_stub::Published) {
    let nats = built.nats.as_ref().expect("the NATS stub");
    let addr = built.socket().await.addr();
    let outcome = ws_connect(addr, &resolve(built, template), &auth(built, Who::Owner)).await;
    let WsOutcome::Open(ws, _) = outcome else {
        panic!("the tunnel handshake was refused");
    };
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let prefix = format!("vezha.tunnel.{server}.to-agent.");
    let start = within("the start message on NATS", STEP, async {
        loop {
            if let Some(p) = nats.published_on(&prefix).into_iter().find(|p| {
                p.subject.ends_with(&format!(".{start_kind}"))
                    && !known.iter().any(|s| p.subject.contains(*s))
            }) {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let session = start.subject[prefix.len()..]
        .strip_suffix(&format!(".{start_kind}"))
        .expect("the session in the subject")
        .to_string();
    (*ws, session, start)
}

async fn nats_publishes(built: &Built, subject: String, payload: Vec<u8>) {
    let nats = built.nats.as_ref().expect("the NATS stub");
    within(&format!("{payload:?} on {subject}"), STEP, async {
        loop {
            if nats
                .published_on(&subject)
                .iter()
                .any(|p| p.payload == payload)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnels_to_an_agent_on_another_node_ride_nats_with_the_same_framing() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");

    // ---- terminal: start-terminal, terminal-data / terminal-resize, stop-terminal
    let (mut ws, session, start) = open_nats_tunnel(&built, TERMINAL_PATH, "start-terminal").await;
    assert!(start.payload.is_empty());
    let to_agent = |suffix: &str| format!("vezha.tunnel.{server}.to-agent.{session}.{suffix}");
    ws.send_binary(&all_bytes()).await;
    nats_publishes(&built, to_agent("terminal-data"), all_bytes()).await;
    let resize = r#"{"action":"resize","cols":100,"rows":30}"#;
    ws.send_binary(resize.as_bytes()).await;
    nats_publishes(
        &built,
        to_agent("terminal-resize"),
        resize.as_bytes().to_vec(),
    )
    .await;
    ws.send_text(resize).await;
    // the text resize is a second terminal-resize message with the same bytes
    within("the second resize", STEP, async {
        while nats.published_on(&to_agent("terminal-resize")).len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // agent -> client: whatever arrives on vezha.tunnel-out.<session>.> is a binary frame
    nats.inject(
        &format!("vezha.tunnel-out.{session}.terminal"),
        &all_bytes(),
    );
    assert_eq!(expect_binary(&mut ws, "NATS output").await, all_bytes());
    // the NATS path audits the terminal too: the open row, and the typed line. The 256-byte frame
    // above ends in printable bytes with no terminator after them: that tail is a line still
    // being typed (VEZHA-156: an unterminated tail stays pending, it is no longer flushed with
    // the frame), so Ctrl+C drops it before the line this test looks for
    ws.send_binary(b"\x03ls -l\r").await;
    nats_publishes(&built, to_agent("terminal-data"), b"\x03ls -l\r".to_vec()).await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "1",
    )
    .await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand' AND metadata->>'command' = 'ls -l'",
        "1",
    )
    .await;
    ws.send_close(1000, "bye").await;
    nats_publishes(&built, to_agent("stop-terminal"), Vec::new()).await;
    let mut stop_subjects = vec![to_agent("stop-terminal")];
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;

    // ---- vnc: start-vnc, every client frame on the `vnc` subject, stop-vnc
    let (mut ws, session, _) = open_nats_tunnel(&built, VNC, "start-vnc").await;
    let to_agent = |suffix: &str| format!("vezha.tunnel.{server}.to-agent.{session}.{suffix}");
    ws.send_binary(&all_bytes()).await;
    nats_publishes(&built, to_agent("vnc"), all_bytes()).await;
    ws.send_text("plain text").await;
    nats_publishes(&built, to_agent("vnc"), b"plain text".to_vec()).await;
    nats.inject(&format!("vezha.tunnel-out.{session}.vnc"), &pattern(50_000));
    assert_eq!(
        expect_binary(&mut ws, "NATS VNC frame").await,
        pattern(50_000)
    );
    ws.send_close(1000, "bye").await;
    nats_publishes(&built, to_agent("stop-vnc"), Vec::new()).await;
    stop_subjects.push(to_agent("stop-vnc"));

    // ---- docker exec: the container id is the START payload, the data rides the terminal subjects
    let (mut ws, session, start) =
        open_nats_tunnel(&built, CONTAINER_EXEC, "start-docker-exec").await;
    assert_eq!(start.payload, b"c0ffee0123".to_vec());
    let to_agent = |suffix: &str| format!("vezha.tunnel.{server}.to-agent.{session}.{suffix}");
    ws.send_binary(b"ls\r").await;
    nats_publishes(&built, to_agent("terminal-data"), b"ls\r".to_vec()).await;
    ws.send_close(1000, "bye").await;
    nats_publishes(&built, to_agent("stop-docker-exec"), Vec::new()).await;
    stop_subjects.push(to_agent("stop-docker-exec"));

    // each stop went out ONCE: the normal path disarms the `AgentStopOnDrop` guard (VEZHA-139
    // QA). A bounded real wait: it can only make the check pass late, never fail a correct run.
    tokio::time::sleep(Duration::from_millis(300)).await;
    for subject in stop_subjects {
        assert_eq!(
            nats.published_on(&subject).len(),
            1,
            "{subject}: the stop message must be published once"
        );
    }
}

/// VEZHA-174, the consumer side: the node that holds the browser socket relays a
/// `vezha.tunnel-out.<session>.*` message to it only if it names the server the session was
/// opened for. A message is hand-published (injected) on the NATS stub, as anything that can
/// publish on an unauthenticated NATS can (VEZHA-210): the real routes and relay loops decide.
/// The loops are in order, so the genuine frame that follows the refused ones is what the
/// browser sees first; a refused message would show up before it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_tunnel_out_message_naming_another_agent_is_not_relayed_to_the_browser() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let other = uuid::Uuid::new_v4();

    // the terminal loop and the loop of the other tunnels (VNC) are two pieces of code
    for (path, start_kind, kind) in [
        (TERMINAL_PATH, "start-terminal", "terminal"),
        (VNC, "start-vnc", "vnc"),
    ] {
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        let subject = |tail: &str| format!("vezha.tunnel-out.{session}.{kind}{tail}");
        nats.inject(&subject(&format!(".{other}")), b"another agent's frame");
        nats.inject(&subject(&format!(".{server}.extra")), b"malformed subject");
        nats.inject(&subject(".not-a-server-id"), b"owner that is no id");
        nats.inject(&subject(&format!(".{server}")), b"genuine frame");
        assert_eq!(
            expect_binary(&mut ws, "the first frame the browser gets").await,
            b"genuine frame".to_vec(),
            "{kind}: a message that names another agent reached the browser"
        );
        // an ingress node of the previous version publishes no owner: relayed (rolling upgrade)
        nats.inject(&subject(""), b"legacy frame");
        assert_eq!(
            expect_binary(&mut ws, "a frame without an owner").await,
            b"legacy frame".to_vec()
        );
        ws.send_close(1000, "bye").await;
    }
}

/// VEZHA-174, both nodes for real: the browser node is the app under test (its terminal and VNC
/// routes, agent not in its hub, NATS on a stub), the ingress node is a second hub with two
/// registered agent streams, B (the server of the session) and A (another server), each with
/// the relay subscriptions production starts, sharing the NATS stub. The browser opens a
/// session on B; agent A then sends a frame naming that session id, followed by B's own frame:
/// the browser must see B's frame first (A's never reaches it), and B's later frames still flow.
/// On the unfixed ingress A's frame is published on `vezha.tunnel-out.<session>.<kind>` and the
/// browser receives it first.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_frame_an_agent_names_for_another_agents_session_never_reaches_that_agents_browser() {
    use crate::grpc_modes::tunnel_out_qa_tests::IngressNode;
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let ingress = IngressNode::start(nats.url()).await;
    let mut b = ingress.connect_agent(server).await;
    let a = ingress.connect_agent(Uuid::new_v4()).await;
    let tunnel_relay = format!("vezha.tunnel.{server}.>");
    within("the ingress relay of B", STEP, async {
        while !nats.subscriptions().contains(&tunnel_relay) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    for (path, start_kind, start_command, vnc) in [
        (TERMINAL_PATH, "start-terminal", 8, false),
        (VNC, "start-vnc", 3, true),
    ] {
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        b.wait_command(start_command).await;
        ingress.frame(&a, &session, vnc, b"forged by agent A").await;
        ingress
            .frame(&b, &session, vnc, b"genuine from agent B")
            .await;
        assert_eq!(
            expect_binary(&mut ws, "the first frame the browser of B gets").await,
            b"genuine from agent B".to_vec(),
            "{start_kind}: a frame agent A named for B's session reached B's browser"
        );
        ingress.frame(&b, &session, vnc, b"second from B").await;
        assert_eq!(
            expect_binary(&mut ws, "B's next frame").await,
            b"second from B".to_vec()
        );
        ws.send_close(1000, "bye").await;
    }
}

/// How long the browser socket of a relayed tunnel may take to close once the agent's stream on the
/// other node ended (VEZHA-240). Before the fix it stayed open for about 209 s (the silence
/// watchdog), so any short bound tells the two apart; the happy path takes a few milliseconds.
const STREAM_END_CLOSE_BOUND: Duration = Duration::from_secs(3);

/// Waits for the close frame of a relayed tunnel's socket within [`STREAM_END_CLOSE_BOUND`]: the
/// code and the reason. Anything else (a data frame, the end of the stream, a timeout) panics.
async fn expect_agent_gone_close(ws: &mut WsClient, what: &str) -> (u16, String) {
    let deadline = tokio::time::Instant::now() + STREAM_END_CLOSE_BOUND;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match ws.next_event(left).await {
            Some(WsEvent::Close(Some(frame))) => return frame,
            Some(WsEvent::Ping(_) | WsEvent::Pong(_)) => continue,
            Some(other) => panic!("{what}: expected the close frame, got {other:?}"),
            None => panic!(
                "{what}: the socket was still open {STREAM_END_CLOSE_BOUND:?} after the agent's stream ended"
            ),
        }
    }
}

/// VEZHA-240, the reproduction and the fix, both nodes for real: the browser node is the app under
/// test (agent not in its hub, NATS on a stub), the ingress node is a second hub with the agent's
/// stream. When the agent's stream ends the tunnel's socket must close at once with a normal close
/// frame. Before the fix nothing told the browser node (the ingress node's sweep never saw the
/// relayed session) and the socket stayed open and dead, 209 s measured with a real NATS server.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_relayed_tunnel_closes_when_the_agents_stream_on_the_other_node_ends() {
    use crate::grpc_modes::tunnel_out_qa_tests::IngressNode;
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");

    // the terminal loop and the loop of the other tunnels (VNC) are two pieces of code
    for (path, start_kind, start_command, vnc) in [
        (TERMINAL_PATH, "start-terminal", 8, false),
        (VNC, "start-vnc", 3, true),
    ] {
        let ingress = IngressNode::start(nats.url()).await;
        let mut agent = ingress.connect_agent(server).await;
        let tunnel_relay = format!("vezha.tunnel.{server}.>");
        within("the ingress relay of the agent", STEP, async {
            while !nats.subscriptions().contains(&tunnel_relay) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        agent.wait_command(start_command).await;
        ingress.frame(&agent, &session, vnc, b"alive").await;
        assert_eq!(
            expect_binary(&mut ws, "a frame of the live stream").await,
            b"alive".to_vec()
        );

        ingress.end_agent(&agent).await;
        let (code, reason) = expect_agent_gone_close(&mut ws, start_kind).await;
        assert_eq!(code, 1000, "{start_kind}: a normal close");
        assert!(
            !reason.is_empty(),
            "{start_kind}: the close frame names a reason"
        );
    }
}

/// VEZHA-240: a replaced stream closes the tunnels of the OLD stream only. The agent opens a newer
/// stream (the same server id): the browser socket of a session started on the old one closes at
/// once, and a tunnel opened on the new stream stays open and keeps relaying.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_replaced_stream_closes_the_old_relayed_tunnel_and_not_the_new_one() {
    use crate::grpc_modes::tunnel_out_qa_tests::IngressNode;
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let ingress = IngressNode::start(nats.url()).await;
    let mut old = ingress.connect_agent(server).await;
    let tunnel_relay = format!("vezha.tunnel.{server}.>");
    within("the ingress relay of the agent", STEP, async {
        while !nats.subscriptions().contains(&tunnel_relay) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let (mut old_ws, old_session, _) =
        open_nats_tunnel(&built, TERMINAL_PATH, "start-terminal").await;
    old.wait_command(8).await;

    let mut newer = ingress.replace_agent(&old).await;
    expect_agent_gone_close(&mut old_ws, "the tunnel of the replaced stream").await;

    // a tunnel started after the replacement belongs to the new stream
    let (mut ws, session, _) = open_nats_tunnel_excluding(
        &built,
        TERMINAL_PATH,
        "start-terminal",
        &[old_session.as_str()],
    )
    .await;
    newer.wait_command(8).await;
    // the late end of the OLD stream (its cleanup runs after the replacement) closes nothing new
    ingress.end_agent(&old).await;
    ingress
        .frame(&newer, &session, false, b"from the new stream")
        .await;
    assert_eq!(
        expect_binary(&mut ws, "a frame of the new stream").await,
        b"from the new stream".to_vec()
    );
    assert!(
        ping_barrier(&mut ws).await.is_empty(),
        "the new stream's tunnel is open and quiet"
    );
    ws.send_close(1000, "bye").await;
}

/// VEZHA-240: only the owner closes. A `closed` message naming another server, naming no owner or
/// malformed does not close a relayed tunnel (a forged one is refused by the owner gate, an
/// owner-less one is ignored even though an owner-less FRAME is still relayed), and the loops go on
/// (the genuine frame that follows reaches the browser first); the genuine one then closes it with a
/// normal close frame and its reason, in both loops. The message is hand-published (injected) on
/// the NATS stub, as anything that can publish on an unauthenticated NATS can (VEZHA-210).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn only_a_closed_message_of_the_sessions_owner_closes_a_relayed_tunnel() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let other = uuid::Uuid::new_v4();

    for (path, start_kind, kind) in [
        (TERMINAL_PATH, "start-terminal", "terminal"),
        (VNC, "start-vnc", "vnc"),
    ] {
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        let subject = |tail: &str| format!("vezha.tunnel-out.{session}.{tail}");
        // a live, idle tunnel is open
        assert!(ping_barrier(&mut ws).await.is_empty());
        nats.inject(&subject(&format!("closed.{other}")), b"");
        nats.inject(&subject("closed"), b"");
        nats.inject(&subject(&format!("closed.{server}.extra")), b"");
        nats.inject(&subject("closed.not-a-server-id"), b"");
        nats.inject(&subject(&format!("{kind}.{server}")), b"genuine frame");
        assert_eq!(
            expect_binary(&mut ws, "the first frame the browser gets").await,
            b"genuine frame".to_vec(),
            "{kind}: a closed message that is not the owner's reached the browser or closed it"
        );
        assert!(ping_barrier(&mut ws).await.is_empty(), "{kind}: still open");

        // the owner's closed message is never forwarded as a frame: the socket gets the close frame
        nats.inject(&subject(&format!("closed.{server}")), b"");
        let (code, reason) = expect_agent_gone_close(&mut ws, kind).await;
        assert_eq!(code, 1000);
        assert!(!reason.is_empty());
    }
}

/// VEZHA-240: a live stream's tunnel is not touched by the end of ANOTHER agent's stream on the
/// same ingress node (the `closed` message names the session of the stream that ended), and it
/// keeps relaying; the tunnel of the stream that ended closes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_live_relayed_tunnel_stays_open_when_another_agents_stream_ends() {
    use crate::grpc_modes::tunnel_out_qa_tests::IngressNode;
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let ingress = IngressNode::start(nats.url()).await;
    let mut live = ingress.connect_agent(server).await;
    let leaving = ingress.connect_agent(Uuid::new_v4()).await;
    let tunnel_relay = format!("vezha.tunnel.{server}.>");
    within("the ingress relay of the live agent", STEP, async {
        while !nats.subscriptions().contains(&tunnel_relay) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let (mut ws, session, _) = open_nats_tunnel(&built, TERMINAL_PATH, "start-terminal").await;
    live.wait_command(8).await;

    ingress.end_agent(&leaving).await;
    ingress.frame(&live, &session, false, b"heartbeat").await;
    assert_eq!(
        expect_binary(&mut ws, "a frame after the other agent's end").await,
        b"heartbeat".to_vec()
    );
    assert!(ping_barrier(&mut ws).await.is_empty());
    assert!(
        nats.published_on("vezha.tunnel-out.")
            .iter()
            .all(|p| !p.subject.contains(".closed.")),
        "nothing was closed: the leaving agent had no relayed session"
    );
    ws.send_close(1000, "bye").await;
}

/// VEZHA-240 QA: an idle LIVE relayed terminal and VNC tunnel stay open across three agent
/// heartbeats (zero-length frames, about every 6 s in production) with nothing closing them: the
/// heartbeat is an empty frame on the data subject, the `closed` message is told apart by its
/// subject, never by an empty body. Each heartbeat reaches the browser as an empty binary frame
/// (the SPA terminal skips it, the VNC component returns on it).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_idle_live_relayed_tunnel_stays_open_across_three_heartbeats() {
    use crate::grpc_modes::tunnel_out_qa_tests::IngressNode;
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    for (path, start_kind, start_command, vnc) in [
        (TERMINAL_PATH, "start-terminal", 8, false),
        (VNC, "start-vnc", 3, true),
    ] {
        let ingress = IngressNode::start(nats.url()).await;
        let mut agent = ingress.connect_agent(server).await;
        let tunnel_relay = format!("vezha.tunnel.{server}.>");
        within("the ingress relay of the agent", STEP, async {
            while !nats.subscriptions().contains(&tunnel_relay) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        agent.wait_command(start_command).await;
        for beat in 1..=3 {
            ingress.frame(&agent, &session, vnc, b"").await;
            assert_eq!(
                expect_binary(&mut ws, &format!("{start_kind}: heartbeat {beat}")).await,
                Vec::<u8>::new(),
                "{start_kind}: a heartbeat is an empty frame"
            );
            assert!(
                ping_barrier(&mut ws).await.is_empty(),
                "{start_kind}: still open after heartbeat {beat}"
            );
        }
        assert!(
            nats.published_on(&format!("vezha.tunnel-out.{session}.closed."))
                .is_empty(),
            "{start_kind}: nothing told the browser node that the stream ended"
        );
        ws.send_close(1000, "bye").await;
        ingress.end_agent(&agent).await;
    }
}

/// VEZHA-240 QA, the consequence of a `closed` message, pinned: the browser node leaves its loop
/// and runs the cleanup it runs when the user closes the socket, so the stop message for the
/// session goes to the agent (once, whatever a second `closed` does). For a genuine `closed` the
/// agent's stream is already gone and the stop reaches nobody. A FORGED `closed` with the owner's
/// token (anything that can publish on the unauthenticated NATS, VEZHA-210) closes a victim's
/// tunnel and, through that stop, stops the agent's shell: the same capability as forging the stop
/// message itself, which the same publisher already has.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn after_a_closed_message_the_browser_node_stops_the_session_once_and_a_second_closed_is_harmless()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    for (path, start_kind, stop_kind) in [
        (TERMINAL_PATH, "start-terminal", "stop-terminal"),
        (VNC, "start-vnc", "stop-vnc"),
    ] {
        let (mut ws, session, _) = open_nats_tunnel(&built, path, start_kind).await;
        let closed = format!("vezha.tunnel-out.{session}.closed.{server}");
        let stops = || {
            nats.published_on(&format!("vezha.tunnel.{server}.to-agent.{session}."))
                .into_iter()
                .filter(|p| p.subject.ends_with(&format!(".{stop_kind}")))
                .count()
        };
        assert_eq!(stops(), 0, "{start_kind}: not stopped while it is live");
        nats.inject(&closed, b"");
        nats.inject(&closed, b"a second one, with a body");
        let (code, _) = expect_agent_gone_close(&mut ws, start_kind).await;
        assert_eq!(code, 1000);
        within(&format!("the {stop_kind} message"), STEP, async {
            while stops() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await; // (absence, bounded)
        assert_eq!(stops(), 1, "{start_kind}: stopped once");
    }
}

// ---- the token in the query string ------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_token_query_parameter_is_ignored_by_the_streams_the_tunnels_and_the_dashboard() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let owner_token = built
        .app
        .stub
        .mint(&token_spec(Who::Owner, built.fixture.as_ref()));
    let admin_token = built
        .app
        .stub
        .mint(&token_spec(Who::Admin, built.fixture.as_ref()));
    let ip = vec![("x-forwarded-for".to_string(), next_client_ip())];

    // the tunnels and the two SSE streams read the Authorization header or the
    // auth cookie only (TASK-039-D removed `?token=`)
    for (template, code) in [
        (TERMINAL, "0x000B0001"),
        (VNC, "0x000B0002"),
        (CONTAINER_EXEC, "0x000B0003"),
    ] {
        let path = format!("{}?token={owner_token}", resolve(&built, template));
        let WsOutcome::Refused(response) = ws_connect(addr, &path, &ip).await else {
            panic!("{template}: a token in the query string opened a tunnel");
        };
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{template}");
        assert_eq!(
            super::characterization::code_of(&response).as_deref(),
            Some(code)
        );
    }
    for (template, code) in [(LIVE, "0x000E0004"), (HISTORY, "0x000E0001")] {
        let path = format!("{}?token={owner_token}", resolve(&built, template));
        let response = http_request(addr, "GET", &path, &ip, &[]).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{template}");
        assert_eq!(
            super::characterization::code_of(&response).as_deref(),
            Some(code)
        );
    }

    // the dashboard refuses it too (VEZHA-143, VEZHA-99): a platform admin's token in the URL
    // is a request without a credential, the dashboard's own answer to one, and nothing is
    // upgraded. A non-admin's, a garbage, a blank and an expired token in the query are the
    // same answer: the query is not read, so what it holds cannot change the verdict.
    let anonymous = match ws_connect(addr, DASHBOARD, &ip).await {
        WsOutcome::Refused(response) => response,
        WsOutcome::Open(..) => panic!("the dashboard opened with no credential"),
    };
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        super::characterization::code_of(&anonymous).as_deref(),
        Some("0x0008000A")
    );
    let expired_admin = built
        .app
        .stub
        .mint(&token_spec(Who::Admin, built.fixture.as_ref()).expired());
    for (what, token) in [
        ("a platform admin's token", admin_token.as_str()),
        ("a non-admin's token", owner_token.as_str()),
        ("a garbage token", "not-a-token"),
        ("a blank token", "%20"),
        ("an expired platform admin's token", expired_admin.as_str()),
    ] {
        let path = format!("{DASHBOARD}?token={token}");
        let response = match ws_connect(addr, &path, &ip).await {
            WsOutcome::Refused(response) => response,
            WsOutcome::Open(..) => panic!("the dashboard opened for {what} in the query string"),
        };
        assert_eq!(response.status, anonymous.status, "{what}");
        assert_eq!(
            super::characterization::code_of(&response),
            super::characterization::code_of(&anonymous),
            "{what}"
        );
        assert_eq!(response.text(), anonymous.text(), "{what}");
        // the token is echoed nowhere in the answer
        let everything = format!("{:?} {}", response.headers, response.text());
        for secret in [
            admin_token.as_str(),
            owner_token.as_str(),
            expired_admin.as_str(),
        ] {
            assert!(
                !everything.contains(secret),
                "{what}: a token is in the answer"
            );
        }
    }
    // the tunnels give the same status to a missing credential
    let tunnel = resolve(&built, TERMINAL);
    let WsOutcome::Refused(bare) = ws_connect(addr, &tunnel, &ip).await else {
        panic!("a tunnel opened with no credential");
    };
    assert_eq!(
        bare.status, anonymous.status,
        "the tunnels' status for a missing credential"
    );
}

/// VEZHA-143: the credential the dashboard takes is the one the tunnels take (the
/// Authorization header or the auth cookie), and a token in the query string never decides.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dashboard_takes_the_header_or_cookie_credential_of_the_tunnels_and_a_query_token_never_decides()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let mint = |who: Who| {
        built
            .app
            .stub
            .mint(&token_spec(who, built.fixture.as_ref()))
    };
    let admin_token = mint(Who::Admin);
    let owner_token = mint(Who::Owner);
    let expired_admin = built
        .app
        .stub
        .mint(&token_spec(Who::Admin, built.fixture.as_ref()).expired());
    let ip = || ("x-forwarded-for".to_string(), next_client_ip());
    let bearer = |token: &str| ("authorization".to_string(), format!("Bearer {token}"));
    let cookie = |token: &str| ("cookie".to_string(), format!("auth_token={token}"));

    // a valid platform admin is let in by the header and by the cookie, the credentials of the
    // tunnels, and the first snapshot arrives
    for (how, credential) in [
        ("the Authorization header", bearer(&admin_token)),
        ("the auth cookie", cookie(&admin_token)),
    ] {
        let WsOutcome::Open(mut ws, head) = ws_connect(addr, DASHBOARD, &[credential, ip()]).await
        else {
            panic!("the dashboard refused a platform admin's token in {how}");
        };
        assert_eq!(head.status, StatusCode::SWITCHING_PROTOCOLS, "{how}");
        assert!(
            matches!(
                ws.expect_data("the first snapshot", STEP).await,
                WsEvent::Text(_)
            ),
            "{how}"
        );
    }
    // a non-admin is 403 with the platform-admin text, an invalid or expired token is 401, in
    // the header and in the cookie alike
    for (how, credential, status) in [
        (
            "a non-admin's header",
            bearer(&owner_token),
            StatusCode::FORBIDDEN,
        ),
        (
            "a non-admin's cookie",
            cookie(&owner_token),
            StatusCode::FORBIDDEN,
        ),
        (
            "a garbage header",
            bearer("not-a-token"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a garbage cookie",
            cookie("not-a-token"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "an expired header",
            bearer(&expired_admin),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "an expired cookie",
            cookie(&expired_admin),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let WsOutcome::Refused(response) = ws_connect(addr, DASHBOARD, &[credential, ip()]).await
        else {
            panic!("the dashboard opened for {how}");
        };
        assert_eq!(response.status, status, "{how}");
        if status == StatusCode::FORBIDDEN {
            assert_eq!(
                super::characterization::code_of(&response).as_deref(),
                Some("0x0008000B"),
                "{how}"
            );
        }
    }
    // a query token is never a second chance and never a way round the gate: a valid admin
    // header with a garbage token in the query is the admin's, and an invalid credential with a
    // valid admin token in the query is refused
    let path = format!("{DASHBOARD}?token=not-a-token");
    let WsOutcome::Open(mut ws, _) = ws_connect(addr, &path, &[bearer(&admin_token), ip()]).await
    else {
        panic!("a garbage token in the query refused a platform admin's header");
    };
    assert!(matches!(
        ws.expect_data("the first snapshot", STEP).await,
        WsEvent::Text(_)
    ));
    let path = format!("{DASHBOARD}?token={admin_token}");
    for (how, credential) in [
        ("a garbage header", bearer("not-a-token")),
        ("a non-admin's header", bearer(&owner_token)),
        ("an expired cookie", cookie(&expired_admin)),
    ] {
        let WsOutcome::Refused(response) = ws_connect(addr, &path, &[credential, ip()]).await
        else {
            panic!("a platform admin's token in the query string rescued {how}");
        };
        assert!(
            response.status == StatusCode::UNAUTHORIZED || response.status == StatusCode::FORBIDDEN,
            "{how}: {}",
            response.status
        );
    }
}

/// VEZHA-143 QA: a token in the query string of the dashboard upgrade reaches no log line. The
/// capture is at TRACE level (every level of every crate in the process, not only the warnings the
/// other suites read), on this thread (the tests run on a current-thread runtime and the socket
/// server is a task of it). Neither the whole token nor any of its three segments may appear;
/// a canary line proves the capture is attached.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_token_in_the_query_of_the_dashboard_upgrade_reaches_no_log_line() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let admin_token = built
        .app
        .stub
        .mint(&token_spec(Who::Admin, built.fixture.as_ref()));
    let owner_token = built
        .app
        .stub
        .mint(&token_spec(Who::Owner, built.fixture.as_ref()));
    let ip = vec![("x-forwarded-for".to_string(), next_client_ip())];

    let log = super::auth_db_outage_tests::LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::warn!("vezha143-log-canary");

    for token in [&admin_token, &owner_token] {
        let path = format!("{DASHBOARD}?token={token}");
        let WsOutcome::Refused(response) = ws_connect(addr, &path, &ip).await else {
            panic!("the dashboard opened for a token in the query string");
        };
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    }
    let text = log.text();
    assert!(
        text.contains("vezha143-log-canary"),
        "the capture is attached"
    );
    for token in [&admin_token, &owner_token] {
        assert!(
            !text.contains(token.as_str()),
            "a whole token is in the log"
        );
        for segment in token.split('.').filter(|segment| segment.len() >= 16) {
            assert!(
                !text.contains(segment),
                "a segment of a token is in the log: {segment}"
            );
        }
    }
}

// ---- the dashboard ----------------------------------------------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dashboard_pushes_a_fresh_snapshot_about_every_three_seconds() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Plain, &dirs).await;
    let addr = built.socket().await.addr();
    // Taken BEFORE the handshake: the server builds its first snapshot after the upgrade, so
    // every snapshot is built after this instant whatever the delay in reading the first one
    // (VEZHA-228 TL: the freshness rule below is measured from here, with no slack for the
    // reading of the first snapshot).
    let opened_at = Instant::now();
    let WsOutcome::Open(mut ws, _) = ws_connect(addr, DASHBOARD, &auth(&built, Who::Admin)).await
    else {
        panic!("the dashboard refused a platform admin");
    };
    let first = match ws.expect_data("the first snapshot", STEP).await {
        WsEvent::Text(text) => serde_json::from_str::<serde_json::Value>(&text).expect("JSON"),
        other => panic!("{other:?}"),
    };
    // the first message is immediate; the snapshot is rebuilt from the database
    // every time, so a new user shows in a later one
    let first_at = Instant::now();
    let before = first["totalUsers"].as_i64().unwrap();
    // The insert runs on its own task, so that the arrival time of each snapshot below is
    // taken when the snapshot arrives and never after a slow insert (VEZHA-228: on an
    // overloaded host the connect and the insert took most of the 3 s interval, and the
    // interval was then measured from the END of the insert: 1.96 s).
    let url = built.app.db.as_ref().unwrap().url().to_string();
    let insert = tokio::spawn(async move {
        let client = connect_postgres(&url, "dashboard-change")
            .await
            .expect("connect");
        super::oidc_stub::SeedUser::new("late-arrival@vezha.test")
            .insert(&client)
            .await;
        Instant::now()
    });
    // 3 s cadence: not immediate, not far beyond it. The cadence is measured from the
    // ARRIVAL of the first snapshot to the arrival of the fourth, over three intervals, so
    // that a delay in reading one of them (a starved test thread) moves the result by a
    // third of what it would move one interval. The lower bound is 2.4 s per interval so
    // that a 2 s cadence is caught (TL review mutation; three 2 s intervals are 6 s, below
    // the 7.2 s bound).
    async fn next_total(ws: &mut WsClient, n: usize) -> i64 {
        match ws
            .expect_data(&format!("snapshot number {n}"), Duration::from_secs(30))
            .await
        {
            WsEvent::Text(text) => serde_json::from_str::<serde_json::Value>(&text).expect("JSON")
                ["totalUsers"]
                .as_i64()
                .unwrap(),
            other => panic!("{other:?}"),
        }
    }
    let mut totals = vec![before];
    for n in 2..=4 {
        totals.push(next_total(&mut ws, n).await);
    }
    let waited = first_at.elapsed();
    assert!(
        waited > Duration::from_millis(3 * 2400) && waited < Duration::from_secs(3 * 8),
        "three snapshot intervals took {waited:?} (the cadence is 3 s each)"
    );
    // The new user shows in the snapshots built after the insert ended. On a slow host the
    // insert can end after the fourth snapshot was built, so once it has ended a few more
    // snapshots are read until one follows the database; the count never goes back.
    let inserted_at = insert.await.expect("the insert of the new user");
    for n in 5..=7 {
        if totals.last() == Some(&(before + 1)) {
            break;
        }
        totals.push(next_total(&mut ws, n).await);
    }
    assert_eq!(
        totals.last().copied(),
        Some(before + 1),
        "the snapshots do not follow the database: {totals:?}"
    );
    assert!(
        totals.windows(2).all(|pair| pair[0] <= pair[1]),
        "{totals:?}"
    );
    // "Every time": a snapshot that cannot have been built before the insert ended must show the
    // new user (VEZHA-228 QA: reading snapshots until the user appears would pass a dashboard that
    // rebuilds its totals only every few snapshots). The server builds a snapshot, sends it and
    // sleeps 3 s before the next one, so snapshot number k is built at least (k - 1) intervals
    // (taken as 2.4 s, the lower bound asserted above, which also covers a cadence that is not
    // exactly 3 s) after the first one was built, and the first was built after `opened_at` (taken
    // before the handshake). That bound does not depend on when the test READ any snapshot, so a
    // starved test thread cannot break it (VEZHA-228 TL: the QA version measured from the reading
    // of the first snapshot and allowed 1.5 s of slack for it). The new user was inserted
    // `inserted_after_open` after `opened_at` at the latest (the clock is read after the commit),
    // so a snapshot that cannot have been built before then must show the user: the first
    // snapshot after a quick insert, as before this ticket, and a slow insert (a loaded host)
    // only exempts the snapshots that may have been built before it.
    let inserted_after_open = inserted_at.saturating_duration_since(opened_at);
    for (index, total) in totals.iter().enumerate() {
        let earliest_build = Duration::from_millis(2400) * u32::try_from(index).unwrap();
        assert!(
            *total == before + 1 || earliest_build <= inserted_after_open,
            "snapshot number {} was built at least {earliest_build:?} after the handshake began, the new user was inserted {inserted_after_open:?} after it, and the snapshot still shows {total} users: the dashboard is not rebuilt from the database every time: {totals:?}",
            index + 1
        );
    }
    // a client close ends the stream: the loop sees the close frame
    ws.send_close(1000, "bye").await;
    let end = ws
        .expect_end("the dashboard to end", Duration::from_secs(10))
        .await;
    assert!(
        matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_)),
        "{end:?}"
    );
}

// ---- server-sent events -----------------------------------------------------

async fn open_sse(built: &Built, who: Who, template: &str) -> SseStream {
    let addr = built.socket().await.addr();
    let stream = sse_open(addr, &resolve(built, template), &auth(built, who)).await;
    assert_eq!(stream.head.status, StatusCode::OK);
    stream
}

fn data_json(event: &[String]) -> serde_json::Value {
    let data = event
        .iter()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or_else(|| panic!("an event without data: {event:?}"));
    serde_json::from_str(data).expect("the data is JSON")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_live_telemetry_follows_the_agent_and_drives_the_on_demand_collectors() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let mark = agent.mark();
    let started = Instant::now();
    let mut stream = open_sse(
        &built,
        Who::Viewer,
        "/api/clusters/{cluster_id}/servers/{server_id}/live-telemetry?includeProcesses=true",
    )
    .await;
    // a viewer of the process list makes the hub push a config update that
    // switches the Processes collector (feature 1) on, before any event
    agent_got(
        &built,
        "the config update that enables processes",
        mark,
        |r| match r {
            Received::ConfigUpdate { active_collectors } if active_collectors.contains(&1) => {
                Some(())
            }
            _ => None,
        },
    )
    .await;
    // the first event comes after one second, not at once
    let first = stream.expect_event("the first event", STEP).await;
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(data_json(&first)["seq"], 7);

    // a new sample from the agent shows up in the next events (1 Hz)
    let mut newer = fake_agent::sample_telemetry(server);
    newer.seq = 8;
    agent.send_telemetry(newer).await;
    within("an event with seq 8", Duration::from_secs(8), async {
        loop {
            let event = stream.expect_event("a telemetry event", STEP).await;
            if data_json(&event)["seq"] == 8 {
                return;
            }
        }
    })
    .await;

    // the client leaves: after the 5 s debounce the hub switches the collector off
    let leave_mark = agent.mark();
    let left_at = Instant::now();
    drop(stream);
    agent_got(
        &built,
        "the config update that disables processes",
        leave_mark,
        |r| match r {
            Received::ConfigUpdate { active_collectors } if !active_collectors.contains(&1) => {
                Some(())
            }
            _ => None,
        },
    )
    .await;
    // the stop is DEBOUNCED by 5 s (a viewer that comes back within it cancels
    // it): never before 4.5 s after the client left
    assert!(
        left_at.elapsed() >= Duration::from_millis(4500),
        "the collector was stopped {:?} after the viewer left",
        left_at.elapsed()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_live_telemetry_keeps_streaming_until_the_next_tick_after_the_user_is_blocked() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut stream = open_sse(&built, Who::Viewer, LIVE).await;
    assert_eq!(
        data_json(&stream.expect_event("the first event", STEP).await)["seq"],
        7
    );
    // the stream is authorised at its start and re-checked by the 60 s watchdog tick
    // (VEZHA-139), not per event: blocking the user does not end it before the tick, and
    // the next events still carry the server's metrics
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "sse-block")
        .await
        .expect("connect");
    let viewer = built.fixture.as_ref().unwrap().id("user_id");
    client
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = $1",
            &[&viewer],
        )
        .await
        .expect("block the viewer");
    for _ in 0..2 {
        assert_eq!(
            data_json(&stream.expect_event("an event after the block", STEP).await)["seq"],
            7
        );
    }
    // the tick ends it
    read_to_end_after_a_tick(&mut stream).await;
    assert!(
        stream.ended(),
        "the tick must end the blocked user's stream"
    );
    // a NEW stream for the same user is refused
    let addr = built.socket().await.addr();
    let refused = http_request(
        addr,
        "GET",
        &resolve(&built, LIVE),
        &auth(&built, Who::Viewer),
        &[],
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dashboard_counts_live_sessions_from_the_tunnel_registry() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    // two terminals of the same user on the same server, and one VNC session
    let (mut first, _) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let (mut second, _) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let (mut vnc, _) = open_tunnel(&built, Who::Owner, VNC, 3).await;

    let WsOutcome::Open(mut dashboard, _) =
        ws_connect(addr, DASHBOARD, &auth(&built, Who::Admin)).await
    else {
        panic!("the dashboard refused a platform admin");
    };
    let frame = |event: WsEvent| match event {
        WsEvent::Text(text) => serde_json::from_str::<serde_json::Value>(&text).expect("JSON"),
        other => panic!("{other:?}"),
    };
    // the next snapshots until one carries `(terminals, vnc)`; every snapshot on the way is one of
    // the `allowed` pairs (a count never jumps over a state it must pass through)
    let mut wait_for = async |what: &str, want: (i64, i64), allowed: &[(i64, i64)]| {
        within(what, Duration::from_secs(20), async {
            loop {
                let snapshot = frame(
                    dashboard
                        .expect_data("a snapshot", Duration::from_secs(10))
                        .await,
                );
                let seen = (
                    snapshot["activeTerminalSessions"]
                        .as_i64()
                        .expect("a number"),
                    snapshot["activeVncSessions"].as_i64().expect("a number"),
                );
                if seen == want {
                    return;
                }
                assert!(
                    allowed.contains(&seen),
                    "{what}: saw {seen:?} in {snapshot}"
                );
            }
        })
        .await;
    };
    // the VNC session is counted (it was the constant 0), next to both terminals
    wait_for("two terminals and a VNC session", (2, 1), &[(2, 1)]).await;

    // one of the two terminals closes: ONE is taken off, the other terminal and the VNC session
    // stay counted (the audit-row SQL took both terminals off)
    second.send_close(1000, "bye").await;
    wait_for("one terminal closed", (1, 1), &[(2, 1), (1, 1)]).await;
    // the VNC session closes: the terminal stays
    vnc.send_close(1000, "bye").await;
    wait_for("the VNC session closed", (1, 0), &[(1, 1), (1, 0)]).await;
    // the last terminal closes: back to 0 and 0
    first.send_close(1000, "bye").await;
    wait_for("everything closed", (0, 0), &[(1, 0), (0, 0)]).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dashboard_drops_the_sessions_of_an_ended_agent_stream() {
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let (_terminal, _) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let (_vnc, _) = open_tunnel(&built, Who::Owner, VNC, 3).await;
    let WsOutcome::Open(mut dashboard, _) =
        ws_connect(addr, DASHBOARD, &auth(&built, Who::Admin)).await
    else {
        panic!("the dashboard refused a platform admin");
    };
    let counts = |event: WsEvent| match event {
        WsEvent::Text(text) => {
            let snapshot: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            (
                snapshot["activeTerminalSessions"]
                    .as_i64()
                    .expect("a number"),
                snapshot["activeVncSessions"].as_i64().expect("a number"),
            )
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        counts(dashboard.expect_data("a snapshot", STEP).await),
        (1, 1)
    );
    // the agent's stream ends with both sessions open: the hub closes their tunnels, so the
    // dashboard drops them (the browsers' sockets are still being closed)
    built.agent.as_mut().expect("a fake agent").disconnect();
    within(
        "a snapshot without the sessions of the ended stream",
        Duration::from_secs(20),
        async {
            loop {
                let seen = counts(
                    dashboard
                        .expect_data("a snapshot", Duration::from_secs(10))
                        .await,
                );
                if seen == (0, 0) {
                    return;
                }
                assert!(seen == (1, 1), "a count in between: {seen:?}");
            }
        },
    )
    .await;
}

/// `(activeSshSession, activeVncSession)` of each row of the platform-admin server list, by name.
async fn listed_session_flags(built: &Built) -> std::collections::BTreeMap<String, (bool, bool)> {
    let list = call(
        built,
        Some(Who::Admin),
        "GET",
        "/api/platform-admin/servers",
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    list.json()
        .as_array()
        .expect("an array")
        .iter()
        .map(|row| {
            (
                row["name"].as_str().expect("a name").to_string(),
                (
                    row["activeSshSession"].as_bool().expect("a boolean"),
                    row["activeVncSession"].as_bool().expect("a boolean"),
                ),
            )
        })
        .collect()
}

/// Polls the server list until web-01 shows `want` (the other servers must show nothing).
async fn wait_for_session_flags(built: &Built, what: &str, want: (bool, bool)) {
    within(what, Duration::from_secs(20), async {
        loop {
            let flags = listed_session_flags(built).await;
            assert!(
                flags
                    .iter()
                    .all(|(name, seen)| name == "web-01" || *seen == (false, false)),
                "a server without a session shows one: {flags:?}"
            );
            if flags["web-01"] == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// VEZHA-93: `activeSshSession` and `activeVncSession` of the platform-admin server list were the
/// constants `false`; they are the live terminal and VNC sessions of that server in the hub
/// (VEZHA-149's per-node counts): a terminal of a registered fake agent shows only as SSH, a
/// VNC session only as VNC, a closed session takes its flag off, no other server shows any.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_platform_admin_server_list_shows_the_live_terminal_and_vnc_sessions_of_a_server() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    assert_eq!(
        listed_session_flags(&built).await["web-01"],
        (false, false),
        "no session yet"
    );
    let (mut terminal, _) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    wait_for_session_flags(&built, "a terminal shows as SSH", (true, false)).await;
    let (mut vnc, _) = open_tunnel(&built, Who::Owner, VNC, 3).await;
    wait_for_session_flags(&built, "a VNC session shows next to it", (true, true)).await;
    terminal.send_close(1000, "bye").await;
    wait_for_session_flags(&built, "the terminal closed", (false, true)).await;
    vnc.send_close(1000, "bye").await;
    wait_for_session_flags(&built, "everything closed", (false, false)).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_sends_one_event_per_hour_then_done_and_ends() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    assert_eq!(stream.head.header("cache-control"), Some("no-cache"));
    let events = stream.read_to_end(STEP, 20).await;
    assert_eq!(events.len(), 5, "{events:?}");
    for (index, event) in events.iter().enumerate() {
        let json = data_json(event);
        assert_eq!(json["chunk"], index);
        assert_eq!(json["totalChunks"], 4);
        assert_eq!(json["done"], index == 4);
    }
    assert!(stream.ended());
    // the stream ENDS after the done event: the connection is closed
    assert!(stream.next_event(STEP).await.is_none());
}

// ---- a chunk that cannot be read ends the historical stream (VEZHA-150) --------------
//
// Before VEZHA-150 a chunk whose query failed was logged and sent as an EMPTY chunk, and the
// stream went on to the next chunk and to `done`: a client drew a silent gap. Now the stream ends
// with an SSE event named `error` (the name the browser's EventSource routes to `onerror`) whose
// data is `{"error": <fixed text>, "code": "0x000E0005"}`; no chunk and no `done` follow it.

/// The detail the planted failure carries in its database error: it must never reach the log
/// (which keeps severity, message and SQLSTATE) or the client.
const PLANTED_DETAIL: &str = "planted-detail-9d41c7";

/// Makes the chunk query number `fail_at` of the NEXT historical stream (counted from 1, one per
/// chunk; the range query that plans the stream reads the view first and is call 0, VEZHA-20)
/// fail with a database error whose message and detail say `planted`; every other chunk
/// query reads the real rows. `metric_samples_1m` becomes a view over the real table that takes a
/// number from a sequence once per query, whatever the query reads (a chunk with no rows counts
/// too: the call sits on the preserved side of a left join).
async fn plant_a_failing_chunk(built: &Built, fail_at: i64) {
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-plant")
        .await
        .expect("connect");
    client
        .batch_execute(&format!(
            "ALTER TABLE metric_samples_1m RENAME TO metric_samples_1m_real;
             CREATE SEQUENCE history_calls;
             CREATE FUNCTION history_chunk_call() RETURNS int LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('history_calls') = {fail_at} + 1 THEN
                     RAISE EXCEPTION 'planted failure of chunk query {fail_at}'
                         USING DETAIL = '{PLANTED_DETAIL}';
                 END IF;
                 RETURN 1;
             END $$;
             CREATE VIEW metric_samples_1m AS
                 SELECT r.bucket, r.server_id, r.metric_key, r.avg_val, r.min_val, r.max_val,
                        r.sample_count
                 FROM (SELECT history_chunk_call() AS ok) g
                 LEFT JOIN metric_samples_1m_real r ON g.ok = 1;"
        ))
        .await
        .expect("plant the failure");
}

/// The error event: named `error`, the body of an API error with the fixed text and the code,
/// and nothing of the database in it.
fn assert_the_history_error_event(event: &[String]) {
    assert!(
        event.iter().any(|line| line == "event: error"),
        "the failure is an event named `error`: {event:?}"
    );
    assert_eq!(
        data_json(event),
        serde_json::json!({"error": "failed to read historical metrics", "code": "0x000E0005"})
    );
    let text = event.join("\n");
    for leaked in [
        PLANTED_DETAIL,
        "planted",
        "metric_samples",
        "SELECT",
        "db error",
    ] {
        assert!(
            !text.contains(leaked),
            "`{leaked}` reached the client: {text}"
        );
    }
}

/// The history of web-01 has four hourly chunks, and the chunk query number `fail_at` fails: the
/// chunks before it arrive as before, the error event follows them, and the stream ENDS (no later
/// chunk, no `done`); the cause is in the log and the parameters of the query are not.
async fn the_history_stream_ends_with_an_error_when_chunk_query(fail_at: i64) {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    plant_a_failing_chunk(&built, fail_at).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let (log, _guard) = super::auth_db_outage_tests::capture_warnings();
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    let events = stream.read_to_end(STEP, 20).await;
    let failed = usize::try_from(fail_at - 1).unwrap();
    assert_eq!(events.len(), failed + 1, "{events:?}");
    let buckets_of_chunk = [3, 1, 0, 0];
    for (index, event) in events[..failed].iter().enumerate() {
        assert_eq!(
            event.len(),
            1,
            "a chunk is one unnamed data line: {event:?}"
        );
        let json = data_json(event);
        assert_eq!(json["chunk"], index);
        assert_eq!(json["totalChunks"], 4);
        assert_eq!(json["done"], false);
        assert_eq!(
            json["metrics"].as_array().unwrap().len(),
            buckets_of_chunk[index],
            "{json}"
        );
    }
    assert_the_history_error_event(&events[failed]);
    assert!(stream.ended());
    assert!(
        stream.next_event(STEP).await.is_none(),
        "nothing follows the error"
    );
    let log = log.text();
    assert!(
        log.contains("historical stream chunk query failed"),
        "{log}"
    );
    assert!(
        log.contains(&format!("planted failure of chunk query {fail_at}")),
        "the cause is in the log: {log}"
    );
    for parameter in [PLANTED_DETAIL, server.to_string().as_str()] {
        assert!(!log.contains(parameter), "`{parameter}` was logged: {log}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_ends_with_an_error_event_when_the_first_chunk_fails() {
    the_history_stream_ends_with_an_error_when_chunk_query(1).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_ends_with_an_error_event_when_a_middle_chunk_fails() {
    // the third of four: two chunks with data arrive, then the error; the fourth is never read
    the_history_stream_ends_with_an_error_when_chunk_query(3).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_ends_with_an_error_event_when_the_last_chunk_fails() {
    // the last chunk fails: the stream does not finish with `done` as if it were whole
    the_history_stream_ends_with_an_error_when_chunk_query(4).await;
}

/// A healthy stream is what it was: four unnamed data events, one per hour, then `done` with
/// `chunk` = `totalChunks` (4 of 4: the index after the last data chunk, kept on purpose, see
/// the comment at the `done` event) and the end of the stream. No `error` event, no extra field.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_when_healthy_is_unnamed_data_events_then_done_with_no_error() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    let events = stream.read_to_end(STEP, 20).await;
    assert_eq!(events.len(), 5, "{events:?}");
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.len(), 1, "one unnamed data line: {event:?}");
        assert!(event[0].starts_with("data: {"), "{event:?}");
        let json = data_json(event);
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["chunk", "done", "metrics", "totalChunks"]);
        assert_eq!(json["chunk"], index);
        assert_eq!(json["totalChunks"], 4);
        assert_eq!(json["done"], index == 4);
    }
    assert_eq!(data_json(&events[4])["metrics"], serde_json::json!([]));
    assert!(stream.ended());
}

/// The database goes away while a chunk query runs (every connection of the metrics database is
/// terminated and no new one is accepted): the stream ends with the same error event, it neither
/// hangs nor panics, and the cause is logged without the parameters of the query.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_ends_with_the_error_event_when_the_metrics_database_goes_away() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    allow_chunks(&gate, 2).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let (log, _guard) = super::auth_db_outage_tests::capture_warnings();
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    for index in 0..2 {
        let chunk = next_data_event(&mut stream, "a chunk before the outage").await;
        assert_eq!(chunk["chunk"], index);
    }
    // the third chunk query is in flight, held at the gate
    wait_for_chunk_query(&gate, 3).await;
    // (from the admin database: a database cannot disallow connections from inside itself)
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let admin = connect_postgres(metrics.admin_url(), "history-outage")
        .await
        .expect("connect to the admin database");
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {name} ALLOW_CONNECTIONS false;
             SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}';",
            name = metrics.name()
        ))
        .await
        .expect("take the metrics database down");
    let events = stream.read_to_end(STEP, 400).await;
    assert!(stream.ended(), "the stream hangs: {events:?}");
    assert_the_history_error_event(events.last().expect("the error event"));
    assert!(
        events[..events.len() - 1]
            .iter()
            .all(|event| data_json(event)["done"] == false),
        "no `done` after an outage: {events:?}"
    );
    let log = log.text();
    assert!(
        log.contains("historical stream chunk query failed"),
        "{log}"
    );
    assert!(
        !log.contains(&server.to_string()),
        "a parameter of the query was logged: {log}"
    );
}

/// The pool has no connection to hand out BETWEEN two chunks (the `pool.get()` of a chunk, not
/// its query): chunk query 3 is held at the gate; meanwhile the pool condemns its connection
/// (`mark_stalled`, as a caller that gave up on a silent database does) and the database stops
/// accepting new connections, WITHOUT cutting the one the held query runs on. Query 3 then
/// finishes on its old connection and is delivered, and the `get()` of chunk 4 has to reconnect
/// and cannot: the stream ends with the same single error event, no fourth chunk, no `done`,
/// and the log names the pool's own answer, not a parameter of the query.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_ends_with_the_error_event_when_the_pool_fails_between_chunks() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    allow_chunks(&gate, 2).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let (log, _guard) = super::auth_db_outage_tests::capture_warnings();
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    for index in 0..2 {
        let chunk = next_data_event(&mut stream, "a chunk before the failure").await;
        assert_eq!(chunk["chunk"], index);
    }
    // the third chunk query is in flight, held at the gate
    wait_for_chunk_query(&gate, 3).await;
    let pool = built
        .app
        .state
        .metrics_db
        .as_ref()
        .expect("a metrics pool")
        .clone();
    assert!(
        pool.mark_stalled(pool.generation()),
        "the first report on the connection of the held query"
    );
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let admin = connect_postgres(metrics.admin_url(), "history-no-connection")
        .await
        .expect("connect to the admin database");
    // (no pg_terminate_backend: the held query must finish on its connection)
    admin
        .batch_execute(&format!(
            "ALTER DATABASE {name} ALLOW_CONNECTIONS false",
            name = metrics.name()
        ))
        .await
        .expect("stop the metrics database accepting connections");
    allow_chunks(&gate, 3).await;
    let events = stream.read_to_end(STEP, 400).await;
    assert!(stream.ended(), "the stream hangs: {events:?}");
    assert_eq!(events.len(), 2, "chunk 3, then the error: {events:?}");
    let third = data_json(&events[0]);
    assert_eq!(third["chunk"], 2, "{third}");
    assert_eq!(third["done"], false);
    assert_the_history_error_event(&events[1]);
    assert!(
        stream.next_event(STEP).await.is_none(),
        "nothing follows the error"
    );
    let log = log.text();
    assert!(
        log.contains("historical stream chunk: no metrics connection"),
        "the pool's own answer is logged: {log}"
    );
    assert!(
        !log.contains("historical stream chunk query failed"),
        "the failure was in the pool, not in a query: {log}"
    );
    assert!(
        !log.contains(&server.to_string()),
        "a parameter of the query was logged: {log}"
    );
}

// ---- the bytes of the historical stream on the wire (VEZHA-150 QA) --------------------
//
// The tests above read the stream as events (lines between blank lines). These read it as BYTES
// of the body, the way a browser's EventSource does, so that an extra field (`id:`, `retry:`), a
// second terminating event, a changed key order or a changed separator cannot pass. The healthy
// streams must be byte for byte what the integration tip sent before VEZHA-150 (the expected
// text of the healthy tests was recorded from a build of that tip).

/// Gives server-b (streamed by a platform admin; no samples in the fixture) one raw sample per
/// `(timestamp, value)` and the 1-minute buckets the aggregate would hold for them.
async fn seed_b01_history(built: &Built, samples: &[(&str, f64)]) {
    let server = built.fixture.as_ref().unwrap().id("other_server_id");
    let values = samples
        .iter()
        .map(|(at, value)| format!("('{server}', 'cpu.total', {value}, '{at}')"))
        .collect::<Vec<_>>()
        .join(", ");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-b01-wire")
        .await
        .expect("connect");
    client
        .batch_execute(&format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES {values};
             INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT date_trunc('minute', recorded_at), server_id, metric_key,
                        avg(metric_value), min(metric_value), max(metric_value), count(*)
                 FROM metric_samples WHERE server_id = '{server}'
                 GROUP BY date_trunc('minute', recorded_at), server_id, metric_key;"
        ))
        .await
        .expect("seed the history of server-b");
}

/// The whole body of the historical stream of server-b as the server wrote it, and the response
/// head's content type.
async fn wire_of_b01_history(built: &Built) -> String {
    let template = format!("{HISTORY_OF_B01}?intervalMinutes=1");
    let response = open_sse(built, Who::Admin, &template)
        .await
        .read_body()
        .await;
    assert_eq!(
        response
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    String::from_utf8(response.body.to_vec()).expect("an event stream is UTF-8")
}

/// The data event of chunk `index` of `total`, as the server writes it.
fn wire_chunk(index: usize, total: usize, metrics: &str, done: bool) -> String {
    format!(
        "data: {{\"chunk\":{index},\"totalChunks\":{total},\"metrics\":[{metrics}],\"done\":{done}}}\n\n"
    )
}

fn wire_bucket(at: &str, value: f64) -> String {
    format!(
        "{{\"bucket\":\"{at}\",\"metricKey\":\"cpu.total\",\"avg\":{value:?},\"min\":{value:?},\"max\":{value:?}}}"
    )
}

/// A healthy history is written exactly as before VEZHA-150: no history, one chunk, three
/// chunks with an empty one between, and 26 chunks (24 of them empty): the data events and
/// the `done` event and nothing else, no `event:`, `id:` or `retry:` line.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_wire_bytes_of_a_healthy_history_are_unchanged() {
    // no samples at all: only `done`, 0 of 0
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    assert_eq!(
        wire_of_b01_history(&built).await,
        wire_chunk(0, 0, "", true)
    );

    // one sample: one chunk, then `done` (1 of 1)
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_history(&built, &[("2026-03-10 10:07:30+00", 7.0)]).await;
    let one = wire_bucket("2026-03-10T10:07:00+00:00", 7.0);
    assert_eq!(
        wire_of_b01_history(&built).await,
        format!(
            "{}{}",
            wire_chunk(0, 1, &one, false),
            wire_chunk(1, 1, "", true)
        )
    );

    // three chunks, the middle one without data
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_history(
        &built,
        &[
            ("2026-03-10 10:07:30+00", 7.0),
            ("2026-03-10 12:30:00+00", 9.0),
        ],
    )
    .await;
    let first = wire_bucket("2026-03-10T10:07:00+00:00", 7.0);
    let last = wire_bucket("2026-03-10T12:30:00+00:00", 9.0);
    assert_eq!(
        wire_of_b01_history(&built).await,
        format!(
            "{}{}{}{}",
            wire_chunk(0, 3, &first, false),
            wire_chunk(1, 3, "", false),
            wire_chunk(2, 3, &last, false),
            wire_chunk(3, 3, "", true)
        )
    );

    // many chunks: a day and an hour apart
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_history(
        &built,
        &[
            ("2026-03-10 10:07:30+00", 7.0),
            ("2026-03-11 11:07:30+00", 8.0),
        ],
    )
    .await;
    let newest = wire_bucket("2026-03-11T11:07:00+00:00", 8.0);
    let mut expected = wire_chunk(0, 26, &first, false);
    for index in 1..25 {
        expected.push_str(&wire_chunk(index, 26, "", false));
    }
    expected.push_str(&wire_chunk(25, 26, &newest, false));
    expected.push_str(&wire_chunk(26, 26, "", true));
    assert_eq!(wire_of_b01_history(&built).await, expected);
}

/// The failure is written as exactly one event, `event: error` then its `data:` line then the
/// blank line, with no `id:` and no `retry:` (a `retry:` would change the reconnect delay of
/// the browser) and NOTHING after it, whichever chunk failed: the chunks before it are the
/// bytes of a healthy stream.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_wire_bytes_of_a_failed_chunk_end_with_exactly_one_error_event() {
    let error_event = "event: error\ndata: {\"code\":\"0x000E0005\",\"error\":\"failed to read historical metrics\"}\n\n";
    let first = wire_bucket("2026-03-10T10:07:00+00:00", 7.0);
    let last = wire_bucket("2026-03-10T12:30:00+00:00", 9.0);
    for fail_at in [1, 2, 3] {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
        seed_b01_history(
            &built,
            &[
                ("2026-03-10 10:07:30+00", 7.0),
                ("2026-03-10 12:30:00+00", 9.0),
            ],
        )
        .await;
        plant_a_failing_chunk(&built, fail_at).await;
        let before_the_failure = [
            wire_chunk(0, 3, &first, false),
            wire_chunk(1, 3, "", false),
            wire_chunk(2, 3, &last, false),
        ][..usize::try_from(fail_at - 1).unwrap()]
            .concat();
        assert_eq!(
            wire_of_b01_history(&built).await,
            format!("{before_the_failure}{error_event}"),
            "chunk query {fail_at} failed"
        );
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_sends_a_keep_alive_comment_while_a_chunk_query_is_slow() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    // The range query that plans the stream reads the aggregate too (VEZHA-20), so a lock on the
    // table would hold the response head, not a chunk: the gate view lets the range query pass
    // and holds the first chunk query instead (see `gate_the_history`).
    let gate = gate_the_history(&built).await;
    allow_chunks(&gate, 0).await;
    let mut stream = open_sse(&built, Who::Owner, HISTORY).await;
    // the default keep-alive is 15 s: the first thing on the wire is a comment
    let first = stream
        .expect_event("a keep-alive comment", Duration::from_secs(25))
        .await;
    assert_eq!(first, vec![":".to_string()], "{first:?}");
    // releasing the gate lets the chunks flow again
    allow_chunks(&gate, 1_000_000).await;
    let events = stream.read_to_end(STEP, 400).await;
    let data = data_events(&events);
    assert!(data.len() as i64 > LONG_HISTORY_HOURS, "{}", data.len());
    assert_eq!(data.last().unwrap()["done"], true);
}

/// The range query that plans the stream cannot read the aggregate (it vanished): there is no
/// stream to begin, the answer is the 500 of a failed query with its fixed text, before any event
/// (VEZHA-20: the plan reads the aggregate, a chunk failure after the head is the error EVENT).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_whose_range_cannot_be_read_is_a_500_and_no_stream() {
    let expected = (
        StatusCode::INTERNAL_SERVER_ERROR,
        serde_json::json!({"error": "failed to query time range", "code": "0x00FF0002"}),
    );
    // the aggregate vanished
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "metrics-break-range")
        .await
        .expect("connect");
    client
        .batch_execute("DROP TABLE metric_samples_1m")
        .await
        .expect("drop");
    assert_eq!(refused_history(&built, Who::Owner, HISTORY).await, expected);

    // the very first read of the aggregate fails (call 0 of the planted view)
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    plant_a_failing_chunk(&built, 0).await;
    assert_eq!(refused_history(&built, Who::Owner, HISTORY).await, expected);
}

// ---- the historical stream's chunk range (VEZHA-154) ---------------------------
//
// The chunks read `bucket >= chunk_start AND bucket < chunk_end` from the 1-minute aggregate, and
// a bucket is stamped with its START, so the grid of chunks has to be laid out on the scale of
// the buckets. Before VEZHA-154 it started at the exact time of the oldest raw sample (the bucket
// that holds a first sample taken 30 s into a minute was left out) and ended at the exact time of
// the newest one (a server with one sample got one chunk whose range was empty; a bucket stamped
// exactly at the newest sample was left out). The seed of every suite is hour-aligned, which is
// why this never showed. Each test here gives server-b (no samples in the fixture; a platform
// admin streams it) its own raw samples at fixed, NON-aligned instants in the past and the
// 1-minute buckets the aggregate would hold for them, and reads the whole stream back.

const HISTORY_OF_B01: &str =
    "/api/clusters/{other_cluster_id}/servers/{other_server_id}/historical-metrics-stream";

/// Seeds server-b with the raw `samples` (timestamp literal, value) and their 1-minute buckets
/// (what the continuous aggregate computes: one row per minute with the average, minimum,
/// maximum and count of that minute's samples), streams its history with `interval` minutes and
/// returns every data event, the `done` event last.
async fn history_of_b01(samples: &[(&str, f64)], interval: i32) -> Vec<serde_json::Value> {
    histories_of_b01(samples, &[(interval, None)])
        .await
        .remove(0)
}

/// `history_of_b01` for several runs on ONE app and one seeded history: each run is an
/// `intervalMinutes` and, when given, the time zone the METRICS database sessions get from
/// then on (the database's own setting is changed and the app's one metrics connection is cut
/// so that it reconnects under it; VEZHA-154 QA).
async fn histories_of_b01(
    samples: &[(&str, f64)],
    runs: &[(i32, Option<&str>)],
) -> Vec<Vec<serde_json::Value>> {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let server = built.fixture.as_ref().unwrap().id("other_server_id");
    let values = samples
        .iter()
        .map(|(at, value)| format!("('{server}', 'cpu.total', {value}, '{at}')"))
        .collect::<Vec<_>>()
        .join(", ");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-b01")
        .await
        .expect("connect");
    client
        .batch_execute(&format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES {values};
             INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT date_trunc('minute', recorded_at), server_id, metric_key,
                        avg(metric_value), min(metric_value), max(metric_value), count(*)
                 FROM metric_samples WHERE server_id = '{server}'
                 GROUP BY date_trunc('minute', recorded_at), server_id, metric_key;"
        ))
        .await
        .expect("seed the history of server-b");
    let mut histories = Vec::new();
    for (interval, zone) in runs {
        if let Some(zone) = zone {
            client
                .batch_execute(&format!(
                    "ALTER DATABASE {} SET timezone = '{zone}';",
                    metrics.name()
                ))
                .await
                .expect("set the time zone of the metrics database");
            // the app's metrics connection predates the setting: cut it, wait until it is gone
            // (the pool opens a new one, under the new zone, at the next statement)
            client
                .batch_execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE datname = current_database() AND pid <> pg_backend_pid();",
                )
                .await
                .expect("cut the app's metrics connection");
            for _ in 0..100 {
                let left: i64 = client
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE datname = current_database() AND pid <> pg_backend_pid()",
                        &[],
                    )
                    .await
                    .expect("count the sessions")
                    .get(0);
                if left == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let template = format!("{HISTORY_OF_B01}?intervalMinutes={interval}");
        let mut stream = open_sse(&built, Who::Admin, &template).await;
        let events = data_events(&stream.read_to_end(STEP, 50).await);
        assert!(stream.ended());
        let last = events.last().expect("at least the done event");
        assert_eq!(last["done"], true, "{events:?}");
        assert_eq!(last["metrics"], serde_json::json!([]), "{events:?}");
        // the chunks are numbered from 0 and `done` is the one past the last of them
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event["chunk"], index, "{events:?}");
            assert_eq!(event["totalChunks"], events.len() - 1, "{events:?}");
        }
        histories.push(events);
    }
    histories
}

/// One bucket of a chunk as the API sends it.
fn bucket_at(at: &str, avg: f64, min: f64, max: f64) -> serde_json::Value {
    serde_json::json!({
        "bucket": at,
        "metricKey": "cpu.total",
        "avg": avg,
        "min": min,
        "max": max,
    })
}

/// The planner alone (no database): hourly chunks, each starting where the one before ended, the
/// last one ending at the end of the range, and a range of one minute (the range of a single
/// sample) is one chunk, never none and never an empty one.
#[test]
fn the_history_chunks_are_contiguous_hourly_and_cover_the_range_exactly() {
    let at = |minutes: i64| super::datetime::from_unix(1_773_000_000 + minutes * 60, 0).unwrap();
    for (length, expected) in [
        (1, vec![1]),
        (59, vec![59]),
        (60, vec![60]),
        (61, vec![60, 1]),
        (180, vec![60, 60, 60]),
        (181, vec![60, 60, 60, 1]),
    ] {
        let chunks = super::plan_history_chunks(at(0), at(length));
        let lengths: Vec<i64> = chunks
            .iter()
            .map(|(from, to)| super::datetime::seconds_between(*to, *from) / 60)
            .collect();
        assert_eq!(lengths, expected, "a range of {length} minutes");
        assert_eq!(chunks.first().unwrap().0, at(0));
        assert_eq!(chunks.last().unwrap().1, at(length));
        for pair in chunks.windows(2) {
            assert_eq!(pair[0].1, pair[1].0, "a gap or an overlap: {chunks:?}");
        }
    }
    // an empty or inverted range plans nothing
    assert!(super::plan_history_chunks(at(5), at(5)).is_empty());
    assert!(super::plan_history_chunks(at(5), at(4)).is_empty());
}

/// A history older than the bound is planned from its NEWEST end, in whole hours: exactly the
/// bound's number of chunks, contiguous, the last one ending at the end of the range, the first
/// one starting a whole number of hours after the start (so on a bucket start). A range of
/// exactly the bound, and a part hour over it, are the edges (VEZHA-154 QA).
#[test]
fn the_history_chunks_are_bounded_and_keep_the_newest_hours() {
    let max = super::HISTORY_MAX_CHUNKS;
    let at = |minutes: i64| super::datetime::from_unix(1_773_000_000 + minutes * 60, 0).unwrap();
    // exactly the bound: nothing cut
    let chunks = super::plan_history_chunks(at(0), at(max * 60));
    assert_eq!(chunks.len() as i64, max);
    assert_eq!(chunks.first().unwrap().0, at(0));
    // one minute over the bound: the oldest hour is cut whole, the one minute stays in a short last chunk
    let chunks = super::plan_history_chunks(at(0), at(max * 60 + 1));
    assert_eq!(chunks.len() as i64, max);
    assert_eq!(chunks.first().unwrap().0, at(60));
    assert_eq!(chunks.last().unwrap(), &(at(max * 60), at(max * 60 + 1)));
    // 400 days with a part hour: the bound, the newest end kept, contiguous
    let end = 400 * 24 * 60 + 25;
    let chunks = super::plan_history_chunks(at(0), at(end));
    assert_eq!(chunks.len() as i64, max);
    assert_eq!(chunks.last().unwrap().1, at(end));
    assert_eq!(chunks.last().unwrap().0, at(end - 25));
    assert_eq!(
        super::datetime::seconds_between(chunks.first().unwrap().0, at(0)) % 3600,
        0
    );
    for pair in chunks.windows(2) {
        assert_eq!(pair[0].1, pair[1].0, "a gap or an overlap");
    }
}

/// A first sample 30 s into a minute: its own minute is in the history (acceptance 1).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_includes_the_minute_of_a_first_sample_taken_mid_minute() {
    let events = history_of_b01(
        &[
            ("2026-03-10 10:07:30+00", 10.0),
            ("2026-03-10 10:09:10+00", 20.0),
        ],
        1,
    )
    .await;
    assert_eq!(events.len(), 2, "one chunk and done: {events:?}");
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:07:00+00:00", 10.0, 10.0, 10.0),
            bucket_at("2026-03-10T10:09:00+00:00", 20.0, 20.0, 20.0),
        ]),
        "{events:?}"
    );
}

/// A server with exactly one sample streams that one point, in one chunk, and no empty chunk
/// (acceptance 2).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_server_with_one_sample_streams_that_point_and_no_empty_chunk() {
    let events = history_of_b01(&[("2026-03-10 10:07:30+00", 7.0)], 1).await;
    assert_eq!(events.len(), 2, "one chunk and done: {events:?}");
    assert_eq!(events[0]["totalChunks"], 1);
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T10:07:00+00:00", 7.0, 7.0, 7.0)]),
        "{events:?}"
    );
}

/// One sample at the very start of a minute is a one-point history too (the range of a single
/// sample is its whole minute, not the empty interval from the sample to itself).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_one_sample_on_a_minute_boundary_streams_that_point() {
    let events = history_of_b01(&[("2026-03-10 10:07:00+00", 7.0)], 1).await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T10:07:00+00:00", 7.0, 7.0, 7.0)]),
        "{events:?}"
    );
}

/// Two samples inside one minute are one bucket (both of them in it), not an empty range
/// between them.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_two_samples_in_one_minute_is_one_bucket_of_both() {
    let events = history_of_b01(
        &[
            ("2026-03-10 10:07:10+00", 10.0),
            ("2026-03-10 10:07:50+00", 30.0),
        ],
        1,
    )
    .await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T10:07:00+00:00", 20.0, 10.0, 30.0)]),
        "{events:?}"
    );
}

/// The last bucket of the history is in the stream whether the newest sample is part way into its
/// minute (the last PARTIAL bucket) or exactly on the minute (the bucket is stamped at the sample
/// itself, so a range that ended AT the sample left it out).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_includes_the_last_bucket_partial_or_on_the_minute() {
    let partial = history_of_b01(
        &[
            ("2026-03-10 10:00:00+00", 1.0),
            ("2026-03-10 10:20:40+00", 2.0),
        ],
        1,
    )
    .await;
    assert_eq!(partial.len(), 2, "{partial:?}");
    assert_eq!(
        partial[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:00:00+00:00", 1.0, 1.0, 1.0),
            bucket_at("2026-03-10T10:20:00+00:00", 2.0, 2.0, 2.0),
        ]),
        "{partial:?}"
    );
    let on_the_minute = history_of_b01(
        &[
            ("2026-03-10 10:00:00+00", 1.0),
            ("2026-03-10 10:20:00+00", 2.0),
        ],
        1,
    )
    .await;
    assert_eq!(on_the_minute.len(), 2, "{on_the_minute:?}");
    assert_eq!(
        on_the_minute[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:00:00+00:00", 1.0, 1.0, 1.0),
            bucket_at("2026-03-10T10:20:00+00:00", 2.0, 2.0, 2.0),
        ]),
        "{on_the_minute:?}"
    );
}

/// A history that crosses an hour boundary of the chunk grid: the grid starts at the minute of
/// the first sample (10:30), so the boundary is 11:30, and the buckets either side of it (11:29,
/// 11:30) land in different chunks, each exactly once; the last one, stamped exactly at the
/// newest sample (12:00:00), is there too. Contiguous, no duplicate and no missing bucket.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_chunks_are_contiguous_across_a_chunk_boundary() {
    let events = history_of_b01(
        &[
            ("2026-03-10 10:30:30+00", 1.0),
            ("2026-03-10 11:29:45+00", 2.0),
            ("2026-03-10 11:30:15+00", 3.0),
            ("2026-03-10 12:00:00+00", 4.0),
        ],
        1,
    )
    .await;
    assert_eq!(events.len(), 3, "two chunks and done: {events:?}");
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:30:00+00:00", 1.0, 1.0, 1.0),
            bucket_at("2026-03-10T11:29:00+00:00", 2.0, 2.0, 2.0),
        ]),
        "{events:?}"
    );
    assert_eq!(
        events[1]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T11:30:00+00:00", 3.0, 3.0, 3.0),
            bucket_at("2026-03-10T12:00:00+00:00", 4.0, 4.0, 4.0),
        ]),
        "{events:?}"
    );
}

/// With `intervalMinutes` above 1 the same boundary must not split a COARSE bucket: the grid
/// starts on the coarse bucket of the first sample (10:30 for a sample at 10:32:20 and 5
/// minutes), so the boundary at 11:30 is a coarse bucket start and the coarse bucket 11:30
/// (holding the 1-minute buckets 11:31 and 11:33) is sent once, whole, in the second chunk. Under
/// the grid of exact sample times it was sent twice, in halves, one per chunk.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_never_splits_a_coarse_bucket_across_chunks() {
    let events = history_of_b01(
        &[
            ("2026-03-10 10:32:20+00", 1.0),
            ("2026-03-10 11:31:00+00", 2.0),
            ("2026-03-10 11:33:10+00", 3.0),
        ],
        5,
    )
    .await;
    assert_eq!(events.len(), 3, "two chunks and done: {events:?}");
    assert_eq!(
        events[0]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T10:30:00+00:00", 1.0, 1.0, 1.0)]),
        "{events:?}"
    );
    assert_eq!(
        events[1]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T11:30:00+00:00", 2.5, 2.0, 3.0)]),
        "{events:?}"
    );
}

/// The buckets, and the chunk grid they are cut by, do not depend on the time zone of the
/// database session. `date_trunc('hour', x)` follows the session zone: with a zone that moves by
/// 30 minutes inside the history (Australia/Lord_Howe, end of daylight time 2026-04-04 15:00
/// UTC) the zone's hours drift off the grid of fixed 3600 s chunks and a 60-minute coarse bucket
/// was cut between two chunks and sent twice. A half-hour zone without a change (Kolkata) and a
/// repeated hour (New York, 2026-11-01 06:00 UTC) are held to the same result as UTC: each hour
/// stamped at the UTC hour, once, with every sample counted (VEZHA-154 QA).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_buckets_do_not_depend_on_the_database_time_zone() {
    let cases: [(&str, [(&str, f64); 7]); 3] = [
        (
            "Australia/Lord_Howe",
            [
                ("2026-04-04 13:10:00+00", 1.0),
                ("2026-04-04 14:20:00+00", 2.0),
                ("2026-04-04 14:50:00+00", 4.0),
                ("2026-04-04 15:10:00+00", 8.0),
                ("2026-04-04 15:40:00+00", 16.0),
                ("2026-04-04 16:20:00+00", 32.0),
                ("2026-04-04 16:50:00+00", 64.0),
            ],
        ),
        (
            "America/New_York",
            [
                ("2026-11-01 04:10:00+00", 1.0),
                ("2026-11-01 05:20:00+00", 2.0),
                ("2026-11-01 05:50:00+00", 4.0),
                ("2026-11-01 06:10:00+00", 8.0),
                ("2026-11-01 06:40:00+00", 16.0),
                ("2026-11-01 07:20:00+00", 32.0),
                ("2026-11-01 07:50:00+00", 64.0),
            ],
        ),
        (
            "Asia/Kolkata",
            [
                ("2026-03-10 10:10:00+00", 1.0),
                ("2026-03-10 11:20:00+00", 2.0),
                ("2026-03-10 11:50:00+00", 4.0),
                ("2026-03-10 12:10:00+00", 8.0),
                ("2026-03-10 12:40:00+00", 16.0),
                ("2026-03-10 13:20:00+00", 32.0),
                ("2026-03-10 13:50:00+00", 64.0),
            ],
        ),
    ];
    for (zone, samples) in cases {
        let mut runs = histories_of_b01(&samples, &[(60, None), (60, Some(zone))]).await;
        let in_zone = runs.pop().unwrap();
        let in_utc = runs.pop().unwrap();
        assert_eq!(in_zone, in_utc, "{zone}");
        // the UTC history itself: four UTC hours, one bucket each, none of them split, and the
        // seven samples (1 | 2 4 | 8 16 | 32 64) counted once
        let day = &samples[0].0[..10];
        let first_hour: u32 = samples[0].0[11..13].parse().unwrap();
        let stamp = |k: u32| format!("{day}T{:02}:00:00+00:00", first_hour + k);
        let expected = serde_json::json!([
            bucket_at(&stamp(0), 1.0, 1.0, 1.0),
            bucket_at(&stamp(1), 3.0, 2.0, 4.0),
            bucket_at(&stamp(2), 12.0, 8.0, 16.0),
            bucket_at(&stamp(3), 48.0, 32.0, 64.0),
        ]);
        let streamed: Vec<serde_json::Value> = in_utc
            .iter()
            .flat_map(|event| event["metrics"].as_array().unwrap().iter().cloned())
            .collect();
        assert_eq!(serde_json::json!(streamed), expected, "{zone}: {in_utc:?}");
    }
}

/// `intervalMinutes` outside 1..=60 is clamped (0 and negative to 1, above 60 to 60) and an odd
/// value (7) is the grid of 7-minute buckets that restarts every hour: the history of a
/// mid-minute first sample is the same through every clamped value as through its bound.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_clamps_the_interval_and_keeps_every_bucket_once() {
    let samples = [
        ("2026-03-10 10:07:30+00", 1.0),
        ("2026-03-10 10:09:10+00", 2.0),
        ("2026-03-10 10:41:00+00", 3.0),
    ];
    let intervals = [1, 0, -3, i32::MIN, 60, 61, 1000, i32::MAX, 7];
    let runs: Vec<(i32, Option<&str>)> = intervals.iter().map(|i| (*i, None)).collect();
    let histories = histories_of_b01(&samples, &runs).await;
    let by = |interval: i32| &histories[intervals.iter().position(|i| *i == interval).unwrap()];
    let one = by(1);
    assert_eq!(
        one[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:07:00+00:00", 1.0, 1.0, 1.0),
            bucket_at("2026-03-10T10:09:00+00:00", 2.0, 2.0, 2.0),
            bucket_at("2026-03-10T10:41:00+00:00", 3.0, 3.0, 3.0),
        ]),
        "{one:?}"
    );
    for odd in [0, -3, i32::MIN] {
        assert_eq!(by(odd), one, "interval {odd}");
    }
    let hour = by(60);
    assert_eq!(
        hour[0]["metrics"],
        serde_json::json!([bucket_at("2026-03-10T10:00:00+00:00", 2.0, 1.0, 3.0)]),
        "{hour:?}"
    );
    for odd in [61, 1000, i32::MAX] {
        assert_eq!(by(odd), hour, "interval {odd}");
    }
    let seven = by(7);
    assert_eq!(seven.len(), 2, "{seven:?}");
    assert_eq!(
        seven[0]["metrics"],
        serde_json::json!([
            bucket_at("2026-03-10T10:07:00+00:00", 1.5, 1.0, 2.0),
            bucket_at("2026-03-10T10:35:00+00:00", 3.0, 3.0, 3.0),
        ]),
        "{seven:?}"
    );
}

/// The number of chunks of one stream is bounded: a server with a sample 150 days back and one
/// now (a database whose retention was lifted; production keeps 7 days of raw samples and
/// 90 of 1-minute buckets) streams the newest 100 days of hours, 2400 chunks, not 3600, and the
/// sample of now is in the last of them (VEZHA-154 QA: it was one chunk per hour of the history,
/// 9600 of them, 9599 empty, for 20 s, for a sample 400 days back).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_very_old_sparse_history_is_bounded() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let server = built.fixture.as_ref().unwrap().id("other_server_id");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-b01-sparse")
        .await
        .expect("connect");
    client
        .batch_execute(&format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                 ('{server}', 'cpu.total', 1, date_trunc('minute', now()) - interval '150 days' + interval '30 seconds'),
                 ('{server}', 'cpu.total', 2, now());
             INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT date_trunc('minute', recorded_at), server_id, metric_key,
                        metric_value, metric_value, metric_value, 1
                 FROM metric_samples WHERE server_id = '{server}';"
        ))
        .await
        .expect("seed the sparse history");
    let mut stream = open_sse(
        &built,
        Who::Admin,
        &format!("{HISTORY_OF_B01}?intervalMinutes=60"),
    )
    .await;
    let events = data_events(&stream.read_to_end(STEP, 5000).await);
    assert!(stream.ended());
    assert_eq!(events.len(), 2401, "2400 chunks and done");
    assert_eq!(events[0]["totalChunks"], 2400);
    let last_chunk = &events[2399];
    assert_eq!(last_chunk["done"], false);
    assert_eq!(
        last_chunk["metrics"].as_array().unwrap().len(),
        1,
        "{last_chunk:?}"
    );
    assert_eq!(last_chunk["metrics"][0]["avg"], 2.0);
    // the sample 150 days back is older than the newest 100 days: not streamed
    assert!(
        events[..2399]
            .iter()
            .all(|event| event["metrics"] == serde_json::json!([]))
    );
}

// ---- the historical stream streams the range `metrics-range` offers (VEZHA-20) ----------
//
// The stream planned its chunks from the span of the RAW samples (kept 7 days) and ignored
// `from` / `to`, while `metrics-range` (the range the picker of the history view offers) reports
// the span of the 1-minute aggregate (kept 90 days): every day older than the oldest raw sample
// was offered and never streamed. Both routes now take the span from ONE query
// (`load_metrics_range`) and the stream clamps it by the optional `from` / `to`, which have the
// semantics of `historical-metrics`: the buckets with `from <= bucket <= to`.

/// The planner alone (no database). `t(h, m, s)` is `h:m:s` after an hour-aligned instant.
#[test]
fn the_history_plan_is_the_available_range_clamped_by_the_window() {
    let t = |h: i64, m: i64, s: i64| {
        super::datetime::from_unix(1_773_000_000 + h * 3600 + m * 60 + s, 0).unwrap()
    };
    let plan = super::plan_history_stream;
    let (first, last) = (Some(t(0, 7, 30)), Some(t(2, 30, 10)));

    // no data, or a half of a range: nothing
    assert!(plan(None, None, None, None, 1).is_empty());
    assert!(plan(first, None, None, None, 1).is_empty());
    assert!(plan(None, last, None, None, 1).is_empty());

    // the whole range: from the minute of the first instant to the END of the minute of the last
    let whole = plan(first, last, None, None, 1);
    assert_eq!(
        whole,
        vec![
            (t(0, 7, 0), t(1, 7, 0)),
            (t(1, 7, 0), t(2, 7, 0)),
            (t(2, 7, 0), t(2, 31, 0))
        ]
    );
    // on the grid of 60-minute buckets the chunks still end on the hour; the first one starts at
    // the minute of the first instant (no bucket lies before it)
    assert_eq!(
        plan(first, last, None, None, 60)[0],
        (t(0, 7, 0), t(1, 0, 0))
    );

    // a window inside the range moves the first chunk's lower bound up to `from` (the first
    // coarse bucket then holds only the minutes at or after it) and the end to the minute of `to`
    assert_eq!(
        plan(first, last, Some(t(1, 20, 0)), None, 60),
        vec![(t(1, 20, 0), t(2, 0, 0)), (t(2, 0, 0), t(2, 31, 0))]
    );
    assert_eq!(
        plan(first, last, None, Some(t(1, 20, 30)), 60),
        vec![(t(0, 7, 0), t(1, 0, 0)), (t(1, 0, 0), t(1, 21, 0))]
    );
    assert_eq!(
        plan(first, last, Some(t(1, 20, 0)), Some(t(1, 20, 0)), 60),
        vec![(t(1, 20, 0), t(1, 21, 0))],
        "from == to is the one minute"
    );

    // a bound outside the range is clamped to it
    assert_eq!(
        plan(first, last, Some(t(-100, 0, 0)), Some(t(100, 0, 0)), 1),
        whole
    );

    // an empty window plans nothing: from after to, wholly before and wholly after the range
    assert!(plan(first, last, Some(t(2, 0, 0)), Some(t(1, 0, 0)), 1).is_empty());
    assert!(plan(first, last, None, Some(t(0, 3, 0)), 1).is_empty());
    assert!(plan(first, last, Some(t(5, 0, 0)), None, 1).is_empty());
    assert!(plan(first, last, Some(t(5, 0, 0)), Some(t(6, 0, 0)), 1).is_empty());
}

/// The coarse bucket and minute floors are the UTC expressions of the SQL (`date_trunc('hour') +
/// (minute / interval) * interval`), also for an interval that does not divide the hour.
#[test]
fn the_history_floors_are_the_utc_bucket_expressions() {
    let base = 1_773_000_000; // an hour boundary
    let at = |secs: i64| super::datetime::from_unix(base + secs, 0).unwrap();
    assert_eq!(super::floor_to_minute(at(7 * 60 + 59)), at(7 * 60));
    assert_eq!(super::floor_to_minute(at(7 * 60)), at(7 * 60));
    for (minute, interval, bucket) in [
        (7, 1, 7),
        (7, 5, 5),
        (59, 5, 55),
        (59, 60, 0),
        (44, 45, 0),
        (46, 45, 45),
        (41, 7, 35),
        (6, 7, 0),
    ] {
        assert_eq!(
            super::coarse_bucket_start(at(minute * 60 + 30), interval),
            at(bucket * 60),
            "minute {minute}, interval {interval}"
        );
    }
}

/// Server-b gets one 1-minute bucket a day for 30 days (the 30th is 2026-03-09, 12:07; the value
/// is the number of the day, 1 to 30) and RAW samples for the last 7 of them only: the shape of
/// production, where the aggregate keeps far more than the raw table.
async fn seed_b01_thirty_days_of_buckets_and_seven_of_raw(built: &Built) {
    let server = built.fixture.as_ref().unwrap().id("other_server_id");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-b01-30-days")
        .await
        .expect("connect");
    client
        .batch_execute(&format!(
            "INSERT INTO metric_samples_1m (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT timestamptz '2026-02-08 12:07:00+00' + (n - 1) * interval '24 hours',
                        '{server}', 'cpu.total', n, n, n, 1
                 FROM generate_series(1, 30) n;
             INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at)
                 SELECT '{server}', 'cpu.total', n,
                        timestamptz '2026-02-08 12:07:30+00' + (n - 1) * interval '24 hours'
                 FROM generate_series(24, 30) n;"
        ))
        .await
        .expect("seed 30 days of buckets and 7 days of raw samples");
}

/// The stamp of the 60-minute bucket of day `n` (1 to 30) of that seed.
fn day_of_b01_thirty(n: u32) -> String {
    if n <= 21 {
        format!("2026-02-{:02}T12:00:00+00:00", 7 + n)
    } else {
        format!("2026-03-{:02}T12:00:00+00:00", n - 21)
    }
}

/// Every data event of the stream of server-b with `query` (`?...` or empty), the `done` event
/// last, the chunks numbered from 0 and counted.
async fn stream_of_b01(built: &Built, query: &str) -> Vec<serde_json::Value> {
    let mut stream = open_sse(built, Who::Admin, &format!("{HISTORY_OF_B01}{query}")).await;
    let events = data_events(&stream.read_to_end(STEP, 5000).await);
    assert!(stream.ended(), "{query}");
    let last = events.last().expect("at least the done event");
    assert_eq!(last["done"], true, "{query}");
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event["chunk"], index, "{query}");
        assert_eq!(event["totalChunks"], events.len() - 1, "{query}");
    }
    events
}

/// The `(bucket, avg)` pairs of every chunk of a stream, in the order they were sent.
fn buckets_of(events: &[serde_json::Value]) -> Vec<(String, f64)> {
    events
        .iter()
        .flat_map(|event| event["metrics"].as_array().unwrap().iter())
        .map(|b| {
            (
                b["bucket"].as_str().unwrap().to_string(),
                b["avg"].as_f64().unwrap(),
            )
        })
        .collect()
}

/// The defect: 30 days of buckets, raw samples for the last 7. The stream carries every one of
/// the 30 days, the 23 older than the oldest raw sample included, and starts where
/// `metrics-range` says the history starts (the same query).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_delivers_the_buckets_older_than_the_raw_window() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_thirty_days_of_buckets_and_seven_of_raw(&built).await;

    let events = stream_of_b01(&built, "?intervalMinutes=60").await;
    // 2026-02-08 12:00 to the end of the minute of 2026-03-09 12:07:30: 29 days and 8 minutes
    assert_eq!(events.len(), 29 * 24 + 1 + 1, "697 chunks and done");
    let expected: Vec<(String, f64)> = (1..=30).map(|n| (day_of_b01_thirty(n), n as f64)).collect();
    assert_eq!(buckets_of(&events), expected);
    // days 1 to 23 are older than the oldest raw sample (day 24): the first 23 days of chunks
    let older_than_the_raw = events
        .iter()
        .take(22 * 24 + 1)
        .map(|e| e["metrics"].as_array().unwrap().len())
        .sum::<usize>();
    assert_eq!(
        older_than_the_raw, 23,
        "days 1 to 23, all older than the raw samples"
    );

    // the stream starts where the range route says the history starts: ONE shared query
    let server = built.fixture.as_ref().unwrap().id("other_server_id");
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-b01-range")
        .await
        .expect("connect");
    let (earliest, latest) = super::load_metrics_range(&client, &server.to_string())
        .await
        .expect("the range");
    assert_eq!(
        earliest.map(super::to_rfc3339).as_deref(),
        Some("2026-02-08T12:07:00+00:00")
    );
    assert_eq!(
        latest.map(super::to_rfc3339).as_deref(),
        Some("2026-03-09T12:07:30+00:00")
    );
}

/// `from` / `to` pick the buckets with `from <= bucket <= to` (as `historical-metrics`), in
/// RFC 3339 with `Z` or an offset and in UTC without one, a bound outside the range is clamped,
/// an empty value is an absent one, and the response events are the same ones.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_honours_from_and_to() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_thirty_days_of_buckets_and_seven_of_raw(&built).await;
    let q = |from: &str, to: &str| format!("?intervalMinutes=60&from={from}&to={to}");
    let days = |from: u32, to: u32| -> Vec<(String, f64)> {
        (from..=to)
            .map(|n| (day_of_b01_thirty(n), n as f64))
            .collect()
    };

    // days 13 to 15 (2026-02-20 to 2026-02-22): 72 hourly chunks and nothing else
    let window = stream_of_b01(&built, &q("2026-02-20T00:00:00Z", "2026-02-22T23:59:59Z")).await;
    assert_eq!(window.len(), 72 + 1);
    assert_eq!(buckets_of(&window), days(13, 15));
    // the same window in an offset (the + is %2B in a query) and in UTC without an offset
    let offset = q("2026-02-20T02:00:00%2B02:00", "2026-02-23T00:59:59%2B01:00");
    assert_eq!(stream_of_b01(&built, &offset).await, window);
    let naive = q("2026-02-20T00:00:00", "2026-02-22T23:59:59");
    assert_eq!(stream_of_b01(&built, &naive).await, window);
    // and the way the history view writes it (`Date.toISOString()`, with milliseconds), URL-encoded
    let view = q(
        "2026-02-20T00%3A00%3A00.000Z",
        "2026-02-22T23%3A59%3A59.999Z",
    );
    assert_eq!(stream_of_b01(&built, &view).await, window);

    // the bounds are inclusive and exact to the second: the bucket of 12:07 is in for a `from`
    // of 12:07:00 and out for 12:08:00; a `to` of 12:07:00 keeps it and 12:06:59 drops it
    let day13 = stream_of_b01(&built, &q("2026-02-20T12:07:00Z", "2026-02-20T12:07:30Z")).await;
    assert_eq!(buckets_of(&day13), days(13, 13));
    assert_eq!(day13.len(), 1 + 1, "one chunk and done");
    let after = stream_of_b01(&built, "?intervalMinutes=60&from=2026-02-20T12:08:00Z").await;
    assert_eq!(buckets_of(&after), days(14, 30));
    let before = stream_of_b01(&built, "?intervalMinutes=60&to=2026-02-20T12:06:59Z").await;
    assert_eq!(buckets_of(&before), days(1, 12));
    let upto = stream_of_b01(&built, "?intervalMinutes=60&to=2026-02-20T12:07:00Z").await;
    assert_eq!(buckets_of(&upto), days(1, 13));

    // outside the range: clamped to it, the whole history; an empty value is no value
    let whole = stream_of_b01(&built, "?intervalMinutes=60").await;
    assert_eq!(buckets_of(&whole), days(1, 30));
    let wide = q("2000-01-01T00:00:00Z", "2100-01-01T00:00:00Z");
    assert_eq!(stream_of_b01(&built, &wide).await, whole);
    assert_eq!(stream_of_b01(&built, &q("", "")).await, whole);

    // an empty window is a stream of the `done` event alone, 0 of 0 (the way `historical-metrics`
    // answers it with an empty list): from after to, wholly before the range, wholly after it
    let nothing =
        vec![serde_json::json!({"chunk": 0, "totalChunks": 0, "metrics": [], "done": true})];
    for (from, to) in [
        ("2026-02-22T00:00:00Z", "2026-02-20T00:00:00Z"),
        ("2025-01-01T00:00:00Z", "2026-02-08T12:06:59Z"),
        ("2026-03-09T12:08:00Z", "2027-01-01T00:00:00Z"),
    ] {
        assert_eq!(
            stream_of_b01(&built, &q(from, to)).await,
            nothing,
            "{from} {to}"
        );
    }
}

/// What the stream of `who` answers when it does NOT stream: the status and the JSON body.
async fn refused_history(
    built: &Built,
    who: Who,
    template: &str,
) -> (StatusCode, serde_json::Value) {
    let addr = built.socket().await.addr();
    let stream = sse_open(addr, &resolve(built, template), &auth(built, who)).await;
    let response = stream.read_body().await;
    let body = serde_json::from_slice(&response.body).expect("an error body is JSON");
    (response.status, body)
}

/// A `from` or `to` that is no instant is a 400 with the code the route registered for it
/// (0x000E0006, the next free one of its family), before anything streams; a refused path keeps
/// being refused first: another cluster's path with an invalid `from` is the same answer as
/// without it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_refuses_an_invalid_from_or_to_and_keeps_its_gate() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    seed_b01_thirty_days_of_buckets_and_seven_of_raw(&built).await;
    let refused = serde_json::json!({"error": "invalid datetime", "code": "0x000E0006"});
    for query in [
        "?from=yesterday",
        "?to=tomorrow",
        "?from=2026-13-01T00:00:00Z",
        "?to=2026-02-30T00:00:00Z",
        "?from=2026-02-20&to=2026-02-21T00:00:00Z",
        "?from=2026-02-20T00:00:00Z&to=1e9",
        "?from=%20",
    ] {
        let (status, body) =
            refused_history(&built, Who::Admin, &format!("{HISTORY_OF_B01}{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(body, refused, "{query}");
    }

    // the gate first: a server of another cluster through this cluster's path is refused like an
    // unknown server, whatever the query holds
    let foreign = "/api/clusters/{other_cluster_id}/servers/{server_id}/historical-metrics-stream";
    let plain = refused_history(&built, Who::Owner, foreign).await;
    assert_eq!(plain.0, StatusCode::NOT_FOUND);
    for query in [
        "?from=garbage",
        "?from=2026-02-20T00:00:00Z&to=2026-02-22T00:00:00Z",
    ] {
        assert_eq!(
            refused_history(&built, Who::Owner, &format!("{foreign}{query}")).await,
            plain,
            "{query}"
        );
    }
}

// ---- the historical stream's session watchdog (VEZHA-220) ----------------------
//
// The historical-metrics stream is authorised once, at its start, by the Admin gate
// `require_server_cluster_admin_db`, and used to be the only long-lived session nobody asked
// again: a member removed (or blocked, or demoted) while a long history streamed kept receiving
// it to the last hour. It is now cut by the same watchdog as the live stream, asking the Admin
// gate of the tunnels (`SessionRecheck::RemoteControl`: the same decision as the route's own
// gate, pinned for every kind of caller by
// `ws_session_recheck_tests::db_the_historical_gate_and_the_recheck_that_cuts_its_stream_agree`).
//
// The stream of the fixture is four chunks and over in milliseconds, so the tests make it LONG
// (`LONG_HISTORY_HOURS` hourly chunks, one bucket each) and HOLD it: `metric_samples_1m` becomes
// a view whose scan waits at a gate the test opens chunk by chunk, so a test can stand with the
// stream half delivered, change the rows behind it, jump the clock past a tick and see what the
// tick did.

/// Hours of history of web-01 in the long-stream tests: 200 chunks, the oldest sample at H-200 h.
const LONG_HISTORY_HOURS: i64 = 200;

/// Makes the history of web-01 long and gates its chunk queries. Returns a connection to the
/// metrics stand-in for [`allow_chunks`] and [`wait_for_chunk_query`]. Nothing passes until the
/// test allows it.
async fn gate_the_history(built: &Built) -> tokio_postgres::Client {
    let metrics = built.app.metrics_db.as_ref().expect("a metrics stand-in");
    let client = connect_postgres(metrics.url(), "history-gate")
        .await
        .expect("connect");
    let web = built.fixture.as_ref().unwrap().id("server_id");
    client
        .batch_execute(&format!(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value, recorded_at) VALUES
                 ('{web}', 'cpu.total', 5, date_trunc('hour', NOW()) - interval '{LONG_HISTORY_HOURS} hours');
             ALTER TABLE metric_samples_1m RENAME TO metric_samples_1m_real;
             INSERT INTO metric_samples_1m_real (bucket, server_id, metric_key, avg_val, min_val, max_val, sample_count)
                 SELECT date_trunc('hour', NOW()) - make_interval(hours => h) + interval '10 minutes',
                        '{web}', 'cpu.total', h, h, h, 1
                 FROM generate_series(4, {LONG_HISTORY_HOURS}) AS h;
             CREATE TABLE history_gate (allowed bigint NOT NULL);
             INSERT INTO history_gate VALUES (0);
             CREATE SEQUENCE history_calls;
             CREATE FUNCTION history_gate_wait() RETURNS int LANGUAGE plpgsql AS $$
             DECLARE n bigint := nextval('history_calls');
             BEGIN
                 LOOP
                     EXIT WHEN n <= (SELECT allowed FROM history_gate);
                     PERFORM pg_sleep(0.01);
                 END LOOP;
                 RETURN 1;
             END $$;
             CREATE VIEW metric_samples_1m AS
                 SELECT r.* FROM metric_samples_1m_real r WHERE (SELECT history_gate_wait()) = 1;"
        ))
        .await
        .expect("gate the history");
    client
}

/// Lets the chunk queries up to number `n` (counted from the start of the stream) through, and the
/// range query that PLANS the stream and reads the same view first (VEZHA-20: call number 0 of
/// the count, so every other call is one more than its chunk number).
async fn allow_chunks(gate: &tokio_postgres::Client, n: i64) {
    gate.execute(
        "UPDATE history_gate SET allowed = $1",
        &[&n.saturating_add(1)],
    )
    .await
    .expect("move the gate");
}

/// Starts the count of chunk queries again and holds them all (the next stream starts at 1).
async fn rewind_the_gate(gate: &tokio_postgres::Client) {
    gate.batch_execute(
        "SELECT setval('history_calls', 1, false); UPDATE history_gate SET allowed = 0",
    )
    .await
    .expect("rewind the gate");
}

/// Waits (real time) until chunk query number `n` has reached the gate and is held there.
async fn wait_for_chunk_query(gate: &tokio_postgres::Client, n: i64) {
    within(&format!("chunk query {n} to reach the gate"), STEP, async {
        loop {
            let reached: i64 = gate
                .query_one(
                    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM history_calls",
                    &[],
                )
                .await
                .expect("read the gate counter")
                .get(0);
            if reached > n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// The next event that carries data (the keep-alive comments the jumps of the clock make are
/// skipped).
async fn next_data_event(stream: &mut SseStream, what: &str) -> serde_json::Value {
    loop {
        let event = stream.expect_event(what, STEP).await;
        if event.iter().any(|line| line.starts_with("data: ")) {
            return data_json(&event);
        }
    }
}

/// The data events among `events` (comments dropped), as JSON.
fn data_events(events: &[Vec<String>]) -> Vec<serde_json::Value> {
    events
        .iter()
        .filter(|event| event.iter().any(|line| line.starts_with("data: ")))
        .map(|event| data_json(event))
        .collect()
}

/// A member whose access is revoked while a long history streams: the stream, held with three
/// chunks delivered, ends at the next tick, with no further chunk and no `done` event (a client
/// can tell a cut from a finished history), and the history does not resume when the hold is
/// released. Unfixed, the stream is never ended: it waits for its hold and then runs to the end.
async fn the_historical_stream_ends_at_the_next_tick_when(revoke: Revoke, user: &str) {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    allow_chunks(&gate, 3).await;
    let mut stream = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    for chunk in 0..3 {
        let event = next_data_event(&mut stream, "a chunk before the revocation").await;
        assert_eq!(event["chunk"], chunk);
        assert_eq!(event["done"], false);
        assert!(event["totalChunks"].as_i64().unwrap() > LONG_HISTORY_HOURS);
        assert_eq!(event["metrics"].as_array().unwrap().len(), 1, "{event}");
    }
    wait_for_chunk_query(&gate, 4).await;

    // a tick that finds the user authorised leaves the half delivered stream alone
    tick_and_settle().await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a tick that found the user authorised ended the stream"
    );

    let fixture = built.fixture.as_ref().unwrap();
    run_sql(&built, "history-revoke", &revoke.sql(fixture, user)).await;
    let leftovers = read_to_end_after_a_tick(&mut stream).await;
    assert!(
        stream.ended(),
        "{revoke:?}: the stream must end at the next tick, it is still held"
    );
    assert!(
        data_events(&leftovers).is_empty(),
        "{revoke:?}: a chunk or the done event came after the tick: {leftovers:?}"
    );

    // the hold is released: the history does not come back
    allow_chunks(&gate, 1_000_000).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        stream
            .next_event(Duration::from_millis(300))
            .await
            .is_none()
    );
}

macro_rules! historical_revocation_tests {
    ($($name:ident => ($revoke:expr, $user:expr),)*) => {$(
        #[tokio::test]
        #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
        async fn $name() {
            the_historical_stream_ends_at_the_next_tick_when($revoke, $user).await;
        }
    )*};
}

historical_revocation_tests! {
    sse_historical_stream_ends_at_the_next_tick_when_the_member_is_removed => (Revoke::RemoveMember, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_user_is_blocked => (Revoke::Block, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_user_is_deleted => (Revoke::Delete, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_admin_is_demoted_to_manager => (Revoke::DemoteToManager, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_admin_is_demoted_to_viewer => (Revoke::DemoteToViewer, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_server_is_deleted => (Revoke::DeleteServer, "admin_user_id"),
    sse_historical_stream_ends_at_the_next_tick_when_the_server_moves_to_a_cluster_of_no_access => (Revoke::MoveServerToAClusterOfNoAccess, "admin_user_id"),
}

/// A member who keeps access gets the whole history, byte for byte what the stream sent before
/// the watchdog: the same events, in the same order, ending with `done`, however many ticks go by
/// while it is held half way and whatever happens to OTHER users meanwhile (a Manager removed, a
/// Viewer blocked). The long hold does not make the tick give up on the business connection: the
/// history is read on the metrics pool, the tick on the business pool, and the business
/// connection is the same one at the end (a stalled tick would have replaced it).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_member_who_keeps_access_is_the_whole_history_across_ticks() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;

    // the reference: nothing held, no tick
    allow_chunks(&gate, 1_000_000).await;
    let mut reference = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    assert_eq!(reference.head.header("cache-control"), Some("no-cache"));
    let expected = data_events(&reference.read_to_end(STEP, 400).await);
    assert!(
        expected.len() as i64 > LONG_HISTORY_HOURS,
        "{}",
        expected.len()
    );
    assert_eq!(expected.last().unwrap()["done"], true);
    for (index, event) in expected.iter().enumerate() {
        assert_eq!(event["chunk"], index);
    }

    // the same history held after three chunks, with ticks and changes behind it
    rewind_the_gate(&gate).await;
    allow_chunks(&gate, 3).await;
    let generation = built.app.state.business_db.generation();
    let mut stream = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    let mut got = Vec::new();
    for _ in 0..3 {
        got.push(next_data_event(&mut stream, "a chunk before the ticks").await);
    }
    wait_for_chunk_query(&gate, 4).await;
    for tick in 1..=2 {
        tick_and_settle().await;
        assert!(
            sse_is_still_open(&mut stream).await,
            "the stream ended at tick {tick}, though its member kept the access"
        );
    }
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "history-others",
        &format!(
            "{}; {}",
            Revoke::RemoveMember.sql(fixture, "manager_user_id"),
            Revoke::Block.sql(fixture, "user_id")
        ),
    )
    .await;
    for tick in 3..=4 {
        tick_and_settle().await;
        assert!(
            sse_is_still_open(&mut stream).await,
            "the stream ended at tick {tick}, because of a change to other users"
        );
    }
    assert_eq!(
        built.app.state.business_db.generation(),
        generation,
        "a long history held on the metrics pool made the ticks replace the business connection"
    );

    allow_chunks(&gate, 1_000_000).await;
    got.extend(data_events(&stream.read_to_end(STEP, 400).await));
    assert!(stream.ended());
    assert_eq!(got, expected, "the history changed");
}

/// A tick that gets no answer keeps the stream (the database drops packets: VEZHA-218), and the
/// first tick that can ask after the network is back ends it, on the real router with real
/// sockets, the production bound and a paused clock: the same rule as the live stream.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_survives_a_tick_nobody_answers_and_ends_at_the_next_one_that_can_ask()
 {
    let dirs = TestDirs::create();
    let (built, endpoint) =
        super::characterization::build_database_app_behind_faults(&SUITE, Env::Metrics, &dirs)
            .await;
    let gate = gate_the_history(&built).await;
    allow_chunks(&gate, 3).await;
    let mut stream = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    for _ in 0..3 {
        next_data_event(&mut stream, "a chunk before the outage").await;
    }
    wait_for_chunk_query(&gate, 4).await;

    // the member is removed, and then the network drops every packet to the business database
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "history-blackhole",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    endpoint.blackhole();

    // tick 1: its statements go into the hole and wait, then the bound runs out: kept
    let_the_watchdog_run().await;
    eventually("a tick's statement to be swallowed", || {
        endpoint.swallowed() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a tick that waits ends nothing"
    );
    jump(Duration::from_secs(11)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a tick nobody answers must keep the historical stream"
    );

    // the network is back: the next tick asks on a new connection and sees the removal
    endpoint.restore();
    let_the_watchdog_run().await;
    let leftovers = stream.read_to_end(STEP, 6).await;
    assert!(
        stream.ended(),
        "the first tick that can ask must end the removed member's stream"
    );
    assert!(data_events(&leftovers).is_empty(), "{leftovers:?}");
}

// ---- the historical stream's watchdog: QA of VEZHA-220 -------------------------

/// What the historical stream of `who` carries when nothing is held and no tick comes (the
/// reference of the tests below), and the gate rewound and holding after three chunks.
async fn reference_history_of(
    built: &Built,
    gate: &tokio_postgres::Client,
    who: Who,
) -> Vec<serde_json::Value> {
    allow_chunks(gate, 1_000_000).await;
    let mut stream = open_sse(built, who, HISTORY).await;
    let events = data_events(&stream.read_to_end(STEP, 400).await);
    assert!(events.len() as i64 > LONG_HISTORY_HOURS, "{}", events.len());
    assert_eq!(events.last().unwrap()["done"], true);
    rewind_the_gate(gate).await;
    events
}

/// Opens the stream of `who` with the gate holding it after `delivered` chunks, reads those and
/// waits until the next chunk query stands at the gate.
async fn open_held_after(
    built: &Built,
    gate: &tokio_postgres::Client,
    who: Who,
    delivered: i64,
) -> (SseStream, Vec<serde_json::Value>) {
    allow_chunks(gate, delivered).await;
    let mut stream = open_sse(built, who, HISTORY).await;
    let mut got = Vec::new();
    for _ in 0..delivered {
        got.push(next_data_event(&mut stream, "a chunk before the hold").await);
    }
    wait_for_chunk_query(gate, delivered + 1).await;
    (stream, got)
}

/// A platform admin (`is_admin` of the token: no membership, not the owner) is let in by the
/// Admin gate of the route and kept by every tick: `SessionRecheck::RemoteControl` decides a
/// platform admin as `require_server_cluster_admin_db` does. Held half way across four ticks the
/// stream still ends with the whole history, identical to the reference.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_platform_admin_who_is_not_a_member_is_the_whole_history_across_ticks()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let membership = scalar(
        &built,
        "SELECT ((SELECT count(*) FROM cluster_members WHERE user_id = '{platform_admin_user_id}') \
              + (SELECT count(*) FROM clusters WHERE owner_id = '{platform_admin_user_id}'))::text",
    )
    .await;
    assert_eq!(
        membership, "0",
        "the platform admin of the fixture is a member"
    );

    let expected = reference_history_of(&built, &gate, Who::Admin).await;
    let (mut stream, mut got) = open_held_after(&built, &gate, Who::Admin, 3).await;
    for tick in 1..=4 {
        tick_and_settle().await;
        assert!(
            sse_is_still_open(&mut stream).await,
            "the stream of a platform admin ended at tick {tick}"
        );
    }
    allow_chunks(&gate, 1_000_000).await;
    got.extend(data_events(&stream.read_to_end(STEP, 400).await));
    assert!(stream.ended());
    assert_eq!(got, expected, "the history changed");
}

/// The same platform admin, blocked: the account status comes first at the tick, so the stream
/// is cut like any other user's (a platform admin is no exception to a block).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_platform_admin_ends_at_the_next_tick_when_the_admin_is_blocked()
{
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let (mut stream, _) = open_held_after(&built, &gate, Who::Admin, 3).await;
    tick_and_settle().await;
    assert!(sse_is_still_open(&mut stream).await);
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "history-block-platform-admin",
        &Revoke::Block.sql(fixture, "platform_admin_user_id"),
    )
    .await;
    let leftovers = read_to_end_after_a_tick(&mut stream).await;
    assert!(stream.ended(), "a blocked platform admin's stream went on");
    assert!(data_events(&leftovers).is_empty(), "{leftovers:?}");
}

/// A history that is over before the first tick is never asked about: the member is removed while
/// the stream is held, no tick comes (the clock stays short of `WS_REAUTH_INTERVAL`), and the
/// whole history, `done` included, is delivered to the removed member. This pins the window
/// the design accepts (nothing is checked per chunk).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_that_is_over_before_its_first_tick_is_delivered_whole_to_a_removed_member()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let expected = reference_history_of(&built, &gate, Who::ClusterAdmin).await;
    let (mut stream, mut got) = open_held_after(&built, &gate, Who::ClusterAdmin, 3).await;
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "history-remove-before-the-first-tick",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    // well short of the first tick (60 s from the start of the stream; margin for real time)
    jump(Duration::from_secs(40)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "the stream ended before its first tick"
    );
    allow_chunks(&gate, 1_000_000).await;
    got.extend(data_events(&stream.read_to_end(STEP, 400).await));
    assert!(stream.ended());
    assert_eq!(got, expected);
}

/// The first tick is a full interval after the start of the stream, not before and not
/// later: held and revoked, the stream stands at +40 s and is over at +40 s plus 25.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_is_cut_by_its_first_tick_and_not_before() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let (mut stream, _) = open_held_after(&built, &gate, Who::ClusterAdmin, 3).await;
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "history-remove-first-tick",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    jump(Duration::from_secs(40)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a tick came before the interval was over"
    );
    // the first tick falls inside this jump; one that the database does not answer in time keeps the stream by
    // design and the helper asks again (a tick that WAS answered and left the stream open fails below)
    let leftovers =
        read_to_end_after_ticks_keeping_every_round(&mut stream, Duration::from_secs(25)).await;
    assert!(stream.ended(), "the first tick did not cut the stream");
    assert!(data_events(&leftovers).is_empty(), "{leftovers:?}");
}

/// A tick that lands while the LAST chunk is still being read: kept for a member who still has
/// access (the last chunk and `done` follow, the whole history), cut for a removed one (neither
/// the last chunk nor `done`: a client that waits for `done` can tell it is incomplete).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_with_a_tick_at_its_last_chunk_is_whole_when_kept_and_has_no_done_when_cut()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let fixture = built.fixture.as_ref().unwrap();
    let expected = reference_history_of(&built, &gate, Who::Owner).await;
    let total = expected[0]["totalChunks"].as_i64().unwrap();

    for (who, revoke) in [(Who::Owner, false), (Who::ClusterAdmin, true)] {
        let (mut stream, mut got) = open_held_after(&built, &gate, who, 3).await;
        allow_chunks(&gate, total - 1).await;
        for _ in 3..total - 1 {
            got.push(next_data_event(&mut stream, "a chunk before the last").await);
        }
        wait_for_chunk_query(&gate, total).await;
        assert_eq!(got.len() as i64, total - 1);
        if revoke {
            run_sql(
                &built,
                "history-remove-at-the-last-chunk",
                &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
            )
            .await;
            let leftovers = read_to_end_after_a_tick(&mut stream).await;
            assert!(stream.ended(), "the tick at the last chunk did not cut");
            assert!(data_events(&leftovers).is_empty(), "{leftovers:?}");
            allow_chunks(&gate, 1_000_000).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(
                stream
                    .next_event(Duration::from_millis(300))
                    .await
                    .is_none()
            );
            assert!(
                got.iter().all(|event| event["done"] == false),
                "a done event reached a cut stream"
            );
        } else {
            tick_and_settle().await;
            assert!(sse_is_still_open(&mut stream).await);
            allow_chunks(&gate, 1_000_000).await;
            got.extend(data_events(&stream.read_to_end(STEP, 400).await));
            assert!(stream.ended());
            assert_eq!(got, expected);
            rewind_the_gate(&gate).await;
        }
    }
}

/// Every chunk query takes `millis` more (a slow history that FLOWS: the gate is open). The two
/// streams of a test then run side by side on the one connection of the metrics pool, which
/// hands the chunks to them in turn (a statement held at the gate would block the other stream's
/// whole route, the pool has a single connection).
async fn pace_the_history(gate: &tokio_postgres::Client, millis: i64) {
    gate.batch_execute(&format!(
        "CREATE OR REPLACE FUNCTION history_gate_wait() RETURNS int LANGUAGE plpgsql AS $$
         DECLARE n bigint := nextval('history_calls');
         BEGIN
             LOOP
                 EXIT WHEN n <= (SELECT allowed FROM history_gate);
                 PERFORM pg_sleep(0.01);
             END LOOP;
             PERFORM pg_sleep({millis} / 1000.0);
             RETURN 1;
         END $$"
    ))
    .await
    .expect("pace the history");
}

/// Two members stream the history of one server, both flowing (50 ms a chunk); one is removed
/// mid-stream. The tick ends only that stream (each has its own watchdog and its own user: the
/// cut one stops short of `done`), the other is never disturbed and delivers the whole history.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_streams_of_two_members_only_the_removed_ones_is_cut() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let fixture = built.fixture.as_ref().unwrap();
    let expected = reference_history_of(&built, &gate, Who::Owner).await;
    allow_chunks(&gate, 1_000_000).await;
    pace_the_history(&gate, 50).await;

    let mut removed = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    let mut kept = open_sse(&built, Who::Owner, HISTORY).await;
    let mut removed_got = Vec::new();
    let mut kept_got = Vec::new();
    for _ in 0..5 {
        removed_got.push(next_data_event(&mut removed, "a chunk of the removed one").await);
        kept_got.push(next_data_event(&mut kept, "a chunk of the kept one").await);
    }
    run_sql(
        &built,
        "history-remove-one-of-two",
        &Revoke::RemoveMember.sql(fixture, "admin_user_id"),
    )
    .await;
    // every round's events are kept: no `done` event may come before the cut, in an earlier round either.
    // A tick that gets no answer still fails this test, as it did before: the history FLOWS (50 ms a chunk), so
    // it is complete within the wait of the unanswered round and the stream ends by itself, after `done`
    // (VEZHA-36 O6f; the sites whose stream is held at the gate survive such a tick)
    removed_got.extend(data_events(
        &read_to_end_after_ticks_keeping_every_round(&mut removed, WATCHDOG_JUMP).await,
    ));
    assert!(removed.ended());
    assert!(
        removed_got.iter().all(|event| event["done"] == false),
        "the removed member's stream went on to its end: {} events",
        removed_got.len()
    );
    kept_got.extend(data_events(&kept.read_to_end(STEP, 400).await));
    assert!(kept.ended());
    assert_eq!(kept_got, expected, "the kept member's history changed");
}

/// A member removed and added again between two ticks never loses the stream (the tick asks
/// the database as it is at that moment); one removed at a tick loses it for good: the stream
/// that was cut does not come back when the member is added again, and a NEW stream of the same
/// member opens and delivers the whole history.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_member_removed_and_added_again_is_kept_between_ticks_and_not_revived_after_a_cut()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Metrics, &dirs).await;
    let gate = gate_the_history(&built).await;
    let fixture = built.fixture.as_ref().unwrap();
    let expected = reference_history_of(&built, &gate, Who::ClusterAdmin).await;
    let remove = Revoke::RemoveMember.sql(fixture, "admin_user_id");
    let add_again = format!(
        "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES ('{}', '{}', 'Admin')",
        fixture.id("cluster_id"),
        fixture.id("admin_user_id")
    );

    let (mut stream, _) = open_held_after(&built, &gate, Who::ClusterAdmin, 3).await;
    // removed and added again before the tick: the tick finds a member
    run_sql(
        &built,
        "history-remove-readd",
        &format!("{remove}; {add_again}"),
    )
    .await;
    tick_and_settle().await;
    assert!(
        sse_is_still_open(&mut stream).await,
        "a member added again before the tick lost the stream"
    );
    // removed at the next tick: cut
    run_sql(&built, "history-remove", &remove).await;
    let leftovers = read_to_end_after_a_tick(&mut stream).await;
    assert!(stream.ended(), "the removed member's stream went on");
    assert!(data_events(&leftovers).is_empty(), "{leftovers:?}");
    // added again after the cut: the stream stays over, even once the hold is released
    run_sql(&built, "history-add-again", &add_again).await;
    allow_chunks(&gate, 1_000_000).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        stream
            .next_event(Duration::from_millis(300))
            .await
            .is_none()
    );
    // a new stream of the member is a whole history
    let mut again = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    let got = data_events(&again.read_to_end(STEP, 400).await);
    assert_eq!(got, expected, "the new stream of the re-added member");
}

/// A client that leaves while its history is being read leaves nothing behind: once the server
/// notices (at the next write: a keep-alive comment) the response body, and the watchdog that is
/// part of it, are dropped, so no tick of that stream asks the database again (the business
/// connection is cut, so a tick has to reconnect, and the endpoint counts reconnects) and no
/// task outlives the connection. The metrics connection is free for the next stream, which
/// streams the whole history. A stream that stays open is the control: its tick DOES reconnect.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_historical_stream_of_a_client_that_leaves_leaves_no_tick_and_no_task_behind() {
    let alive = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let dirs = TestDirs::create();
    let (built, endpoint) =
        super::characterization::build_database_app_behind_faults(&SUITE, Env::Metrics, &dirs)
            .await;
    let gate = gate_the_history(&built).await;
    // warm every pool and the listener with one whole history, then take the baseline
    let expected = reference_history_of(&built, &gate, Who::ClusterAdmin).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let baseline = alive();

    let (stream, _) = open_held_after(&built, &gate, Who::ClusterAdmin, 3).await;
    assert!(alive() > baseline, "an open stream holds no task at all?");
    drop(stream);
    // the server notices the closed socket when it next writes: the keep-alive comments
    let mut jumps = 0;
    while alive() > baseline && jumps <= 6 {
        jump(Duration::from_secs(16)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        jumps += 1;
    }
    assert!(
        alive() <= baseline,
        "the tasks of a stream whose client left outlived {jumps} keep-alive intervals"
    );

    // nothing of that stream ticks any more: the business connection is cut (and the network is
    // back at once), so a tick would have to reconnect, and every reconnect is counted
    endpoint.cut();
    endpoint.restore();
    let reconnects = endpoint.accepted();
    jump(Duration::from_secs(61)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    jump(Duration::from_secs(61)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        endpoint.accepted(),
        reconnects,
        "a tick of a stream whose client left still asked the database"
    );

    // the control: a stream that stays open IS asked. The statement the dropped stream left
    // running in Postgres (as when any client leaves) finishes once the gate opens, and the
    // gate is then closed again for the control stream.
    allow_chunks(&gate, 1_000_000).await;
    within("the left-over chunk statement to finish", STEP, async {
        loop {
            let busy: i64 = gate
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                     AND state = 'active' AND pid <> pg_backend_pid() \
                     AND query LIKE '%FROM metric_samples_1m%'",
                    &[],
                )
                .await
                .expect("read pg_stat_activity")
                .get(0);
            if busy == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    rewind_the_gate(&gate).await;
    // the range query that plans the stream passes; the first chunk query is held
    allow_chunks(&gate, 0).await;
    let mut open = open_sse(&built, Who::ClusterAdmin, HISTORY).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    endpoint.cut();
    endpoint.restore();
    let reconnects = endpoint.accepted();
    jump(Duration::from_secs(61)).await;
    eventually("the tick of the open stream to reconnect", || {
        endpoint.accepted() > reconnects
    })
    .await;
    // the metrics connection of the dropped stream is free: the open stream is the whole history
    allow_chunks(&gate, 1_000_000).await;
    let got = data_events(&open.read_to_end(STEP, 400).await);
    assert_eq!(got, expected, "the history after a client left");
    eventually("every task of the streams to be gone", || {
        alive() <= baseline
    })
    .await;
}

// ---- the hub path of the agent proxies (suite 4's routes, live agent) ---------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn forensic_and_integrity_proxies_reach_a_connected_agent_through_the_hub() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    // the forensic report and the integrity watch list need a Total licence: web-01 has one
    let mark = agent.mark();
    let response = call(
        &built,
        Some(Who::Owner),
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
        Some(r#"{"days":14}"#),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        response.json(),
        serde_json::json!({"stub": true, "commandType": 20})
    );
    let (command_type, params) =
        agent_got(&built, "the forensic start command", mark, |r| match r {
            Received::Command {
                command_type,
                params,
                ..
            } => Some((*command_type, params.clone())),
            _ => None,
        })
        .await;
    assert_eq!(command_type, 20);
    assert_eq!(params.get("days").map(String::as_str), Some("14"));

    let mark = agent.mark();
    let response = call(
        &built,
        Some(Who::ClusterAdmin),
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        response.json(),
        serde_json::json!({"stub": true, "commandType": 34})
    );
    let command_type = agent_got(&built, "the watch list command", mark, |r| match r {
        Received::Command { command_type, .. } => Some(*command_type),
        _ => None,
    })
    .await;
    assert_eq!(command_type, 34);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_agent_through_the_hub_is_the_agents_text_in_a_500() {
    let (built, _dirs) = agent_app(AgentScript::Failing).await;
    let response = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        None,
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        response.text()
    );
    assert!(
        response.text().contains("agent refused command 34"),
        "{}",
        response.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_silent_agent_makes_a_command_time_out_after_30_seconds_with_a_504() {
    let (built, _dirs) = agent_app(AgentScript::Silent).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let request = call(&built, Some(Who::Owner), "POST", CONTAINER_RESTART, None);
    tokio::pin!(request);
    // Real time until the command has reached the agent (authorisation and the
    // database are real I/O); from then on the handler only waits on the hub's
    // 30 s timer, which is moved by pausing the clock and advancing it.
    tokio::select! {
        response = &mut request => panic!("the route answered before the agent got the command: {}", response.status),
        _ = agent.wait_for("the command at the silent agent", mark, STEP, |r| {
            matches!(r, Received::Command { command_type: 14, .. }).then_some(())
        }) => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        futures_util::poll!(&mut request).is_pending(),
        "the command timed out after 29 s"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    // 31 s in all: the request must complete by itself now. It is polled by hand
    // (awaiting it under a paused clock would let the runtime jump to ANY timer
    // and hide a longer timeout)
    let mut response = None;
    for _ in 0..50 {
        if let std::task::Poll::Ready(r) = futures_util::poll!(&mut request) {
            response = Some(r);
            break;
        }
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let response = response.expect("the command had not timed out 31 s after it was sent");
    assert_eq!(
        response.status,
        StatusCode::GATEWAY_TIMEOUT,
        "{}",
        response.text()
    );
    assert_eq!(
        super::characterization::code_of(&response).as_deref(),
        Some("0x000D0013")
    );
    assert!(
        response.text().contains("Command timed out"),
        "{}",
        response.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_command_to_an_agent_that_cannot_be_reached_is_a_502_not_connected() {
    // the agent is registered, then its stream ends before the call: is_online
    // is false again by the time the command is sent, so the route answers with
    // the no-agent 502 0x000D0011 (the hub's own 0x000D0012 needs the agent to
    // vanish BETWEEN `is_online` and `send_command`, a race no test can force)
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    built.agent.as_mut().unwrap().disconnect();
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    within("the hub to deregister the agent", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let response = call(&built, Some(Who::Owner), "POST", CONTAINER_RESTART, None).await;
    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        super::characterization::code_of(&response).as_deref(),
        Some("0x000D0011")
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_command_to_an_agent_that_stopped_reading_is_a_502_not_connected_at_the_bound() {
    // VEZHA-200: the agent holds its connection but does not read (a real h2 stream whose window
    // is shut), so the hub's channel to it fills up. The route used to wait for ever; now it
    // answers at the bound with the existing 502 `0x000D0012` ("not connected"), the stream is
    // dropped from the hub, and the next call takes the plain no-agent 502 `0x000D0011`.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_agent_send_timeout(Duration::from_millis(400));
    let agent = built.agent.as_ref().unwrap();
    wait_hub_routes_to(&hub, server, agent).await;
    agent.stop_reading();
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
    assert!(hub.is_online(server).await);

    let response = call(&built, Some(Who::Owner), "POST", CONTAINER_RESTART, None).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_GATEWAY,
        "{}",
        response.text()
    );
    assert_eq!(
        super::characterization::code_of(&response).as_deref(),
        Some("0x000D0012")
    );
    assert!(
        response.text().contains("Agent not connected"),
        "{}",
        response.text()
    );
    assert!(
        !hub.is_online(server).await,
        "the stuck stream is still registered"
    );
    let next = call(&built, Some(Who::Owner), "POST", CONTAINER_RESTART, None).await;
    assert_eq!(next.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        super::characterization::code_of(&next).as_deref(),
        Some("0x000D0011")
    );
}

// ---- QA round: hub registration, audit parser, windows and delays ------------

/// Waits until the hub routes to `agent`: the registration happens just after the
/// welcome, so a probe command is sent until one lands there.
async fn wait_hub_routes_to(
    hub: &crate::grpc_modes::AgentHub,
    server: Uuid,
    agent: &fake_agent::FakeAgent,
) {
    let probe_mark = agent.mark();
    within("the hub to route to the stream", STEP, async {
        loop {
            let _ = hub
                .fire_command(
                    server,
                    9,
                    [("session_id".to_string(), "probe".to_string())].into(),
                )
                .await;
            if !agent.received_since(probe_mark).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Waits until `at_least` agent streams have finished their cleanup in the hub.
/// A stale stream's cleanup changes nothing the test could see, so the count is
/// the only way to know it has run (`AgentHub::stream_cleanups`, test only).
async fn wait_for_stream_cleanups(hub: &crate::grpc_modes::AgentHub, at_least: u64) {
    within("the agent stream cleanup to run in the hub", STEP, async {
        while hub.stream_cleanups() < at_least {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// How many eviction notices (`SessionEvicted`, VEZHA-175) `agent` has been sent.
fn eviction_notices(agent: &fake_agent::FakeAgent) -> usize {
    agent
        .received()
        .iter()
        .filter(|r| matches!(r, Received::SessionEvicted(_)))
        .count()
}

/// Waits until the server has ended `agent`'s stream (an evicted stream ends).
async fn wait_for_stream_end(agent: &fake_agent::FakeAgent) {
    within("the server to end the evicted stream", STEP, async {
        while !agent.stream_ended() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

async fn wait_for_telemetry_seq(hub: &crate::grpc_modes::AgentHub, server: Uuid, seq: u64) {
    within("the telemetry sample in the hub", STEP, async {
        while !hub
            .latest_telemetry(server)
            .await
            .is_some_and(|s| s.seq == seq)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

async fn wait_for_offline(hub: &crate::grpc_modes::AgentHub, server: Uuid) {
    within("the hub to deregister the server", STEP, async {
        while hub.is_online(server).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_reconnecting_agent_stays_online_when_its_old_stream_ends() {
    // VEZHA-153. The agent reconnects while its old gRPC stream is still open: the
    // hub routes to the NEW stream, and when the OLD one ends later (its cleanup
    // runs after the replacement) the new registration, its telemetry and the
    // terminal opened on it must all survive. Since VEZHA-175 the newer registration EVICTS the
    // old stream (it is told, its loop is cancelled), so the old stream's cleanup runs by itself
    // soon after the registration instead of when the test cuts the old stream.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let cleanups = hub.stream_cleanups();
    let second = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &second).await;
    let mut newer = fake_agent::sample_telemetry(server);
    newer.seq = 9;
    second.send_telemetry(newer).await;
    wait_for_telemetry_seq(&hub, server, 9).await;
    // a terminal opened on the NEW stream before the old one ends
    let addr = built.socket().await.addr();
    let mark = second.mark();
    let WsOutcome::Open(mut ws, _) = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::Owner),
    )
    .await
    else {
        panic!("the terminal handshake was refused");
    };
    let session = second.session_of(8, mark).await;

    // the OLD stream is evicted and ends; wait until its cleanup has really run in the hub
    wait_for_stream_cleanups(&hub, cleanups + 1).await;
    wait_for_stream_end(built.agent.as_ref().unwrap()).await;
    assert_eq!(eviction_notices(built.agent.as_ref().unwrap()), 1);

    // the server is still online, with the telemetry of the new stream, and commands
    // reach the new stream and are answered (not the no-agent 502); every check is
    // collected so that a failure shows all of what the old stream's end broke
    let mut broken: Vec<String> = Vec::new();
    if !hub.is_online(server).await {
        broken.push("the hub reports the server offline".to_string());
    }
    let telemetry = hub.latest_telemetry(server).await.map(|s| s.seq);
    if telemetry != Some(9) {
        broken.push(format!(
            "the new stream's telemetry sample is {telemetry:?}, not Some(9)"
        ));
    }
    let mark = second.mark();
    let restarted = call(&built, Some(Who::Owner), "POST", CONTAINER_RESTART, None).await;
    if restarted.status != StatusCode::OK
        || restarted.json()["output"] != "agent output for command 14"
    {
        broken.push(format!(
            "restarting a service answered {} {}",
            restarted.status,
            restarted.text()
        ));
    }
    if !second.received_since(mark).iter().any(|r| {
        matches!(
            r,
            Received::Command {
                command_type: 14,
                ..
            }
        )
    }) {
        broken.push(format!(
            "the new stream was not sent the command: {:?}",
            second.received_since(mark)
        ));
    }
    assert!(
        broken.is_empty(),
        "the end of the OLD stream broke the NEW one: {broken:#?}"
    );
    assert_eq!(hub.connected_count().await, 1);
    let listed = call(&built, Some(Who::Owner), "GET", SERVICES, None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json().as_array().map(Vec::len), Some(2));
    // the terminal opened before stays open and relays both ways
    let mark = second.mark();
    ws.send_binary(b"typed after the old stream ended").await;
    second
        .wait_for(
            "the keystrokes at the new stream",
            mark,
            STEP,
            terminal_data(&session, b"typed after the old stream ended".to_vec(), 1),
        )
        .await;
    second.send_terminal(&session, b"$ ", 1).await;
    assert_eq!(expect_binary(&mut ws, "the new agent's bytes").await, b"$ ");
    assert!(ping_barrier(&mut ws).await.is_empty());
    // and a NEW terminal opens on the new stream
    let mark = second.mark();
    let WsOutcome::Open(mut again, _) = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::Owner),
    )
    .await
    else {
        panic!("the second terminal handshake was refused");
    };
    let session_again = second.session_of(8, mark).await;
    assert_ne!(session_again, session);
    assert!(ping_barrier(&mut again).await.is_empty());

    // when the NEW stream ends too, the server really goes offline and its sample goes
    drop(second);
    wait_for_offline(&hub, server).await;
    assert!(hub.latest_telemetry(server).await.is_none());
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn three_overlapping_reconnects_evict_each_older_stream_once_and_only_the_newest_ends_the_registration()
 {
    // VEZHA-153 + VEZHA-175: three streams for one server, each opened while the previous one
    // is still open (a flapping network). Each registration evicts the stream it replaces (told
    // once, then ended); the newest is never told. Only the end of the NEWEST stream takes the
    // server offline.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let ingress = built.ingress.as_ref().unwrap();
    let cleanups = hub.stream_cleanups();
    let second = fake_agent::FakeAgent::connect(ingress, server, AgentScript::Failing).await;
    wait_hub_routes_to(&hub, server, &second).await;
    let third = fake_agent::FakeAgent::connect(ingress, server, AgentScript::Json).await;
    wait_hub_routes_to(&hub, server, &third).await;
    let mut newest = fake_agent::sample_telemetry(server);
    newest.seq = 33;
    third.send_telemetry(newest).await;
    wait_for_telemetry_seq(&hub, server, 33).await;

    // the first stream and the second were evicted: both ended, each told exactly once
    wait_for_stream_cleanups(&hub, cleanups + 2).await;
    wait_for_stream_end(built.agent.as_ref().unwrap()).await;
    wait_for_stream_end(&second).await;
    assert_eq!(eviction_notices(built.agent.as_ref().unwrap()), 1);
    assert_eq!(eviction_notices(&second), 1);
    assert_eq!(
        eviction_notices(&third),
        0,
        "the newest stream is told nothing"
    );
    assert!(!third.stream_ended());
    assert!(hub.is_online(server).await);
    assert_eq!(hub.latest_telemetry(server).await.map(|s| s.seq), Some(33));
    // commands go to the third stream only (its Json script answers with its own text)
    let answer = hub
        .send_command(server, 10, Default::default())
        .await
        .expect("a command to the registered third stream");
    assert!(answer.success);
    assert!(answer.output.contains(r#""commandType":10"#), "{answer:?}");

    // the third (newest) stream ends: now the server is offline and the sample is gone
    drop(third);
    wait_for_offline(&hub, server).await;
    assert!(hub.latest_telemetry(server).await.is_none());
    assert_eq!(hub.connected_count().await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_end_of_a_single_stream_still_deregisters_the_agent_and_its_telemetry() {
    // VEZHA-153: the ownership check must not stop the normal case
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    assert!(hub.is_online(server).await);
    assert!(hub.latest_telemetry(server).await.is_some());
    let cleanups = hub.stream_cleanups();
    built.agent.as_mut().unwrap().disconnect();
    wait_for_stream_cleanups(&hub, cleanups + 1).await;
    assert!(!hub.is_online(server).await);
    assert!(hub.latest_telemetry(server).await.is_none());
    assert_eq!(hub.connected_count().await, 0);
    // and the agent can come back afterwards
    let again = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &again).await;
    assert!(hub.is_online(server).await);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_new_stream_is_online_and_told_nothing_while_the_old_one_is_evicted() {
    // VEZHA-175: the registration that replaces a live stream must not make the server flicker
    // offline for the new stream (the VEZHA-153 failure, the other way round: the eviction and
    // the cleanup of the evicted stream must not touch the new registration), and the new stream
    // is sent nothing. A monitor asks the hub every millisecond for the whole eviction.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let cleanups = hub.stream_cleanups();
    let monitor = {
        let hub = hub.clone();
        tokio::spawn(async move {
            let (mut samples, mut offline) = (0u64, 0u64);
            loop {
                samples += 1;
                if !hub.is_online(server).await {
                    offline += 1;
                }
                if hub.stream_cleanups() > cleanups {
                    // one more round after the evicted stream's cleanup ran
                    tokio::task::yield_now().await;
                    if !hub.is_online(server).await {
                        offline += 1;
                    }
                    return (samples, offline);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let second = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    let (samples, offline) = within("the evicted stream's cleanup", STEP, monitor)
        .await
        .expect("monitor");
    assert!(samples > 0);
    assert_eq!(
        offline, 0,
        "the server was offline in {offline} of {samples} samples while the old stream was evicted"
    );
    wait_hub_routes_to(&hub, server, &second).await;
    wait_for_stream_end(built.agent.as_ref().unwrap()).await;
    assert_eq!(eviction_notices(built.agent.as_ref().unwrap()), 1);
    // the new stream was sent nothing but the command that routed to it
    assert!(
        second
            .received()
            .iter()
            .all(|r| matches!(r, Received::Command { .. })),
        "the new stream was sent something besides commands: {:?}",
        second.received()
    );
    assert!(!second.stream_ended());
    assert!(hub.is_online(server).await);
    assert_eq!(hub.connected_count().await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_evicted_streams_sessions_are_stopped_before_it_is_told_and_its_sockets_close() {
    // VEZHA-175 (and the VEZHA-199 note): a terminal, a VNC and a docker-exec tunnel are open on
    // the old stream. The agent reconnects (a second live stream): the three browser sockets
    // close at the registration, the OLD agent is sent the stop of each of its sessions (the
    // replaced live agent otherwise keeps its shells until its own stream ends) and only then
    // the eviction notice, and its stream ends. The new agent is sent none of it.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let mut old = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "1",
    )
    .await;
    let second = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &second).await;
    old.expect_all_closed("when the newer stream registered")
        .await;
    let old_agent = built.agent.as_ref().unwrap();
    wait_for_stream_end(old_agent).await;
    let received = old_agent.received();
    let position_of = |wanted: &dyn Fn(&Received) -> bool| received.iter().position(wanted);
    let evicted = position_of(&|r| matches!(r, Received::SessionEvicted(_)))
        .expect("the old stream was never told");
    assert_eq!(eviction_notices(old_agent), 1, "{received:?}");
    // the stop of every session (terminal 9, VNC 4, docker exec 17), each before the notice
    for (name, stop, session) in [
        ("terminal", 9, &old.terminal.1),
        ("VNC", 4, &old.vnc.1),
        ("docker exec", 17, &old.exec.1),
    ] {
        let at = position_of(&|r| {
            matches!(r, Received::Command { command_type, params, .. }
                if *command_type == stop && params.get("session_id") == Some(session))
        })
        .unwrap_or_else(|| panic!("the {name} session was never stopped: {received:?}"));
        assert!(
            at < evicted,
            "the {name} stop came after the notice: {received:?}"
        );
    }
    // the notice is the last message of the old stream, and the new stream saw none of this
    assert_eq!(evicted, received.len() - 1, "{received:?}");
    assert_no_command_for(&second, 0, &old.sessions()).await;
    assert_eq!(eviction_notices(&second), 0);
    // the audit trail of the terminal is complete, once
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    assert_eq!(hub.tunnel_count().await, 0);
    assert!(hub.is_online(server).await);
    // what the user sees next: a new terminal on the new stream works
    let (mut again, session) = open_tunnel_on(&built, &second, Who::Owner, TERMINAL_PATH, 8).await;
    again.send_binary(b"after the eviction").await;
    second
        .wait_for(
            "the keystrokes at the new stream",
            0,
            STEP,
            terminal_data(&session, b"after the eviction".to_vec(), 1),
        )
        .await;
}

// ---- VEZHA-199: the tunnels of an agent stream end with the stream ---------------------------
//
// The real agent stops every session when ITS stream ends (`terminal_mgr.stop_all()`), and the
// stream that replaces it ignores the session ids it never ran: a browser terminal / VNC /
// docker-exec tunnel that outlived its stream stayed open and dead. Each tunnel is recorded
// with the generation of the stream it was opened on; the end of that stream closes it, whether
// or not it still owned the registration, and never touches the tunnels of a newer stream. The
// hub-level rules are in `agent_hub_tests.rs`; here the whole path: real ingress, real routes,
// sockets, audit rows.

/// A tunnel opened for `agent`'s stream: the hub routes to it when the socket is opened, so the
/// session id is the one in the start command `agent` receives.
async fn open_tunnel_on(
    built: &Built,
    agent: &fake_agent::FakeAgent,
    who: Who,
    template: &str,
    start_cmd: i32,
) -> (WsClient, String) {
    let mark = agent.mark();
    let addr = built.socket().await.addr();
    let outcome = ws_connect(addr, &resolve(built, template), &auth(built, who)).await;
    let WsOutcome::Open(ws, _) = outcome else {
        panic!("the tunnel handshake was refused");
    };
    let session = agent.session_of(start_cmd, mark).await;
    (*ws, session)
}

/// The three kinds of browser tunnel, opened on `agent`'s stream.
struct Tunnels {
    terminal: (WsClient, String),
    vnc: (WsClient, String),
    exec: (WsClient, String),
}

impl Tunnels {
    async fn open(built: &Built, agent: &fake_agent::FakeAgent) -> Tunnels {
        Tunnels {
            terminal: open_tunnel_on(built, agent, Who::Owner, TERMINAL_PATH, 8).await,
            vnc: open_tunnel_on(built, agent, Who::Owner, VNC, 3).await,
            exec: open_tunnel_on(built, agent, Who::Owner, CONTAINER_EXEC, 16).await,
        }
    }

    fn sessions(&self) -> [&str; 3] {
        [&self.terminal.1, &self.vnc.1, &self.exec.1]
    }

    /// Every socket of the set ends (plain close: no frame, or a close frame).
    async fn expect_all_closed(&mut self, when: &str) {
        for (name, ws) in [
            ("terminal", &mut self.terminal.0),
            ("vnc", &mut self.vnc.0),
            ("docker exec", &mut self.exec.0),
        ] {
            let end = ws
                .expect_end(&format!("the {name} socket to close {when}"), STEP)
                .await;
            assert!(
                matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_)),
                "{name}: {end:?}"
            );
        }
    }

    /// Every socket of the set is open and relays both ways through `agent`.
    async fn expect_all_relay(&mut self, agent: &fake_agent::FakeAgent, when: &str) {
        for (name, ws, session, vnc) in [
            (
                "terminal",
                &mut self.terminal.0,
                self.terminal.1.clone(),
                false,
            ),
            ("vnc", &mut self.vnc.0, self.vnc.1.clone(), true),
            ("docker exec", &mut self.exec.0, self.exec.1.clone(), false),
        ] {
            assert!(
                ping_barrier(ws).await.is_empty(),
                "{name} {when}: data before anything was sent"
            );
            let mark = agent.mark();
            ws.send_binary(b"typed").await;
            if vnc {
                agent
                    .wait_for(
                        "the VNC input at the agent",
                        mark,
                        STEP,
                        vnc_data(&session, b"typed".to_vec(), 2),
                    )
                    .await;
                agent.send_vnc(&session, b"frame", 1).await;
                assert_eq!(expect_binary(ws, "a VNC frame").await, b"frame", "{when}");
            } else {
                agent
                    .wait_for(
                        "the keystrokes at the agent",
                        mark,
                        STEP,
                        terminal_data(&session, b"typed".to_vec(), 1),
                    )
                    .await;
                agent.send_terminal(&session, b"$ ", 1).await;
                assert_eq!(expect_binary(ws, "terminal output").await, b"$ ", "{when}");
            }
            assert!(
                ping_barrier(ws).await.is_empty(),
                "{name} {when}: the socket is not in sync"
            );
        }
    }
}

/// No command at all reached `agent` since `mark` for any of `sessions`: the hub's closing of a
/// dead stream's tunnels must not send a stop (the stream that ended already stopped its
/// sessions; a newer stream never ran them). The wait is a bounded real one: it can only make
/// the check pass late, never fail a correct run (the stop of a normal end goes out right after
/// the relay loop).
async fn assert_no_command_for(agent: &fake_agent::FakeAgent, mark: usize, sessions: &[&str]) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stray: Vec<Received> = agent
        .received_since(mark)
        .into_iter()
        .filter(|r| match r {
            Received::Command { params, .. } => params
                .get("session_id")
                .is_some_and(|id| sessions.contains(&id.as_str())),
            _ => false,
        })
        .collect();
    assert!(
        stray.is_empty(),
        "commands for the sessions of a dead stream reached the agent: {stray:?}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnels_opened_on_the_old_stream_close_when_a_newer_stream_replaces_it() {
    // VEZHA-199: a terminal, a VNC and a docker-exec tunnel opened on the OLD stream. The agent
    // reconnects (the new stream replaces the old one in the hub, which stays online): the
    // three browser sockets close AT ONCE, at the registration, without waiting for the old
    // stream to end (VEZHA-199 TL: a half-open old stream is noticed only after the hub's
    // keep-alive, about 35 s; the real agent stopped all its sessions with that stream and
    // the new stream ignores their ids). The old stream's own end afterwards changes nothing.
    // Since VEZHA-175 the registration also EVICTS the old stream (see
    // `an_evicted_streams_sessions_are_stopped_before_it_is_told_and_its_sockets_close`).
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let mut old = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;
    for ws in [&mut old.terminal.0, &mut old.vnc.0, &mut old.exec.0] {
        assert!(ping_barrier(ws).await.is_empty());
    }
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "1",
    )
    .await;
    assert_eq!(hub.tunnel_count().await, 3);

    // (the newer registration evicts the old stream, VEZHA-175: its cleanup runs by itself, so the
    // count is read before the newer stream connects)
    let cleanups = hub.stream_cleanups();
    let second = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &second).await;
    // (every command the new stream ever received is checked below: the relay of a closed tunnel
    // sends its stop right after the close, which can be before any mark taken here)
    // the three sockets close with the registration of the newer stream, without waiting for the
    // old stream to end
    old.expect_all_closed("when the newer stream registered")
        .await;
    assert_eq!(hub.tunnel_count().await, 0, "tunnels leaked in the hub");
    // the audit trail of the terminal is complete: the normal exit path ran
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;

    // the evicted old stream's cleanup runs: nothing more happens
    wait_for_stream_cleanups(&hub, cleanups + 1).await;
    // the server is still online on the new stream, and the new stream was told to stop nothing
    assert!(hub.is_online(server).await);
    assert_eq!(hub.tunnel_count().await, 0);
    assert_no_command_for(&second, 0, &old.sessions()).await;

    // what the user sees next: a new terminal on the new stream works
    let mark = second.mark();
    let (mut again, session) = open_tunnel_on(&built, &second, Who::Owner, TERMINAL_PATH, 8).await;
    assert_ne!(session, old.terminal.1);
    again.send_binary(b"after the reconnect").await;
    second
        .wait_for(
            "the keystrokes at the new stream",
            mark,
            STEP,
            terminal_data(&session, b"after the reconnect".to_vec(), 1),
        )
        .await;
    second.send_terminal(&session, b"$ ", 1).await;
    assert_eq!(
        expect_binary(&mut again, "the new agent's bytes").await,
        b"$ "
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnels_opened_on_the_new_stream_stay_open_and_relay_when_the_old_stream_ends() {
    // VEZHA-199, the VEZHA-153 race the other way round: the end of the OLD stream must close
    // the tunnels of the old stream only. Tunnels of all three kinds on both streams. (Since
    // VEZHA-175 the newer registration evicts the old stream, whose cleanup then runs by itself
    // while the tunnels of the new stream are being opened.)
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let mut old = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;
    let cleanups = hub.stream_cleanups();
    let second = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &second).await;
    let mut fresh = Tunnels::open(&built, &second).await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
        "2",
    )
    .await;
    // the old tunnels closed when the second stream registered (VEZHA-199 TL), the new ones
    // are the only ones left
    old.expect_all_closed("when the newer stream registered")
        .await;
    assert_eq!(hub.tunnel_count().await, 3);

    wait_for_stream_cleanups(&hub, cleanups + 1).await;

    old.expect_all_closed("after the old stream ended").await;
    // the three tunnels of the new stream are open and relay both ways
    fresh
        .expect_all_relay(&second, "after the old stream ended")
        .await;
    assert_eq!(hub.tunnel_count().await, 3);
    assert!(hub.is_online(server).await);
    // exactly the old terminal wrote its close row; the new one is still open
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    // (from the first command the new stream ever received: the stop of a closed tunnel goes
    // out right after the close, before any mark taken after the registration)
    assert_no_command_for(&second, 0, &old.sessions()).await;

    // when the new stream ends too, its tunnels close and the second close row is written
    drop(second);
    fresh.expect_all_closed("when the new stream ended").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "2",
    )
    .await;
    wait_for_offline(&hub, server).await;
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnels_close_when_the_old_stream_ends_before_the_new_one_registers() {
    // VEZHA-199: the agent is offline for a moment: the stream ends first (owning the
    // registration: the server goes offline), the new stream comes later. The tunnels of
    // the first close at its end, and the new stream starts clean.
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let mut old = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;

    built.agent.as_mut().unwrap().disconnect();
    wait_for_offline(&hub, server).await;
    old.expect_all_closed("when the only stream ended").await;
    assert_eq!(hub.tunnel_count().await, 0);
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;

    // a tunnel is refused while the agent is offline (as before): the socket closes at once
    let addr = built.socket().await.addr();
    let WsOutcome::Open(mut offline, _) = ws_connect(
        addr,
        &resolve(&built, TERMINAL_PATH),
        &auth(&built, Who::Owner),
    )
    .await
    else {
        panic!("the terminal handshake was refused");
    };
    offline
        .expect_end("the terminal of an offline server to close", STEP)
        .await;

    // the agent is back: its tunnels work, and the old sockets stay closed
    let again = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &again).await;
    let mut fresh = Tunnels::open(&built, &again).await;
    fresh.expect_all_relay(&again, "on the new stream").await;
    assert_eq!(hub.tunnel_count().await, 3);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn three_overlapping_reconnects_close_the_tunnels_of_each_stream_when_it_ends() {
    // VEZHA-199: three streams, each opened while the previous one is still open (a flapping
    // network), a set of tunnels on each. Each registration closes the tunnels of the stream
    // it replaced (VEZHA-199 TL); the two replaced streams then end and change nothing; the
    // third stream's tunnels relay until its own end closes them. (Since VEZHA-175 each newer
    // registration also evicts the stream it replaces: the two replaced streams end by
    // themselves, each told once.)
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    let ingress = built.ingress.as_ref().unwrap();
    let mut first = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;
    let cleanups = hub.stream_cleanups();
    let second = fake_agent::FakeAgent::connect(ingress, server, AgentScript::Obliging).await;
    wait_hub_routes_to(&hub, server, &second).await;
    let mut on_second = Tunnels::open(&built, &second).await;
    let third = fake_agent::FakeAgent::connect(ingress, server, AgentScript::Obliging).await;
    wait_hub_routes_to(&hub, server, &third).await;
    let mut on_third = Tunnels::open(&built, &third).await;
    // each registration closed the tunnels of the stream it replaced (VEZHA-199 TL): the first
    // and the second stream are both still open, but their tunnels are gone
    first
        .expect_all_closed("when the second stream registered")
        .await;
    on_second
        .expect_all_closed("when the third stream registered")
        .await;
    assert_eq!(hub.tunnel_count().await, 3);

    // the replaced streams end (evicted), in either order: nothing more happens to anyone's tunnels
    wait_for_stream_cleanups(&hub, cleanups + 2).await;
    assert_eq!(hub.tunnel_count().await, 3);
    wait_for_stream_end(built.agent.as_ref().unwrap()).await;
    wait_for_stream_end(&second).await;
    assert_eq!(eviction_notices(built.agent.as_ref().unwrap()), 1);
    assert_eq!(eviction_notices(&second), 1);
    assert_eq!(eviction_notices(&third), 0);
    // nobody was told to stop the sessions of a stream that was replaced
    assert_no_command_for(&second, 0, &first.sessions()).await;
    assert_no_command_for(&third, 0, &first.sessions()).await;
    assert_no_command_for(&third, 0, &on_second.sessions()).await;
    on_third
        .expect_all_relay(&third, "after two older streams ended")
        .await;
    assert!(hub.is_online(server).await);

    drop(third);
    on_third
        .expect_all_closed("when the newest stream ended")
        .await;
    wait_for_offline(&hub, server).await;
    assert_eq!(hub.tunnel_count().await, 0);
    // three terminals were opened and closed: one row each
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "3",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_end_of_a_single_stream_closes_all_its_tunnels_and_writes_the_close_audit_row() {
    // VEZHA-199: the plain case (no reconnect): the stream ends and owns the registration.
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let hub = built.app.state.agent_hub.clone();
    let mut tunnels = Tunnels::open(&built, built.agent.as_ref().unwrap()).await;
    tunnels
        .expect_all_relay(built.agent.as_ref().unwrap(), "while the stream lives")
        .await;
    assert_eq!(hub.tunnel_count().await, 3);
    built.agent.as_mut().unwrap().disconnect();
    tunnels.expect_all_closed("when the stream ended").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    assert_eq!(hub.tunnel_count().await, 0);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_terminal_opened_on_the_new_stream_while_the_old_one_is_ending_stays_open() {
    // VEZHA-199: the race itself, through the whole path. The agent reconnects over and over;
    // each time the old stream is cut and a terminal is opened on the NEW stream in the same
    // breath, so the old stream's cleanup runs while (or just before, or just after) the new
    // terminal registers. Whenever the cleanup ran, the new terminal must be open and relay.
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    // (the agent of `agent_app` is replaced by `old_agent`, which evicts it: its cleanup runs by
    // itself, VEZHA-175)
    let cleanups = hub.stream_cleanups();
    let mut old_agent = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &old_agent).await;
    wait_for_stream_cleanups(&hub, cleanups + 1).await;
    let addr = built.socket().await.addr();
    for round in 0..8 {
        // (the newer registration evicts the old stream, VEZHA-175, and its cleanup runs by itself
        // right after it: the count is read before the new stream connects)
        let cleanups = hub.stream_cleanups();
        let new_agent = fake_agent::FakeAgent::connect(
            built.ingress.as_ref().unwrap(),
            server,
            AgentScript::Obliging,
        )
        .await;
        wait_hub_routes_to(&hub, server, &new_agent).await;
        let mark = new_agent.mark();
        // cut the old stream (already evicted: a no-op for the server) and open a terminal on the
        // new one, at once
        old_agent.disconnect();
        let WsOutcome::Open(mut ws, _) = ws_connect(
            addr,
            &resolve(&built, TERMINAL_PATH),
            &auth(&built, Who::Owner),
        )
        .await
        else {
            panic!("round {round}: the terminal handshake was refused");
        };
        let session = new_agent.session_of(8, mark).await;
        wait_for_stream_cleanups(&hub, cleanups + 1).await;
        assert!(
            ping_barrier(&mut ws).await.is_empty(),
            "round {round}: the terminal of the new stream closed or spoke"
        );
        ws.send_binary(b"still here").await;
        new_agent
            .wait_for(
                "the keystrokes at the new stream",
                mark,
                STEP,
                terminal_data(&session, b"still here".to_vec(), 1),
            )
            .await;
        new_agent.send_terminal(&session, b"$ ", 1).await;
        assert_eq!(
            expect_binary(&mut ws, "the new agent's bytes").await,
            b"$ ",
            "round {round}"
        );
        // the next round: this stream becomes the old one, and this terminal closes with it
        old_agent = new_agent;
    }
}

/// The path of the live-telemetry route with `query`.
fn live_with(query: &str) -> String {
    format!("/api/clusters/{{cluster_id}}/servers/{{server_id}}/live-telemetry?{query}")
}

/// The collector number the agent's config carries for the web collectors (`WebStats`).
const WEB_COLLECTORS: i32 = 16;

/// A config update that lists the web collectors (or, with `listed` false, one that does not).
fn web_config(listed: bool) -> impl Fn(&Received) -> Option<()> {
    move |r| match r {
        Received::ConfigUpdate { active_collectors }
            if active_collectors.contains(&WEB_COLLECTORS) == listed =>
        {
            Some(())
        }
        _ => None,
    }
}

/// VEZHA-155: a viewer with `query` is ONE viewer of the web collectors (`web_stats`). The cluster's
/// policy lists the CPU collector only (the cluster page cannot list the web ones), so the first
/// viewer is what makes the hub tell the agent to run them, and the end of its stream, after the
/// 5 s debounce, what makes it stop. `web` and `stream_web` say which sections the first event
/// carries (each flag copies its own section; the fake agent's sample holds both).
async fn web_flags_drive_the_web_collectors(query: &str, web: bool, stream_web: bool) {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_cluster_collectors(server, vec!["cpu".to_string()])
        .await;
    let mark = agent.mark();
    let mut stream = open_sse(&built, Who::Viewer, &live_with(query)).await;
    agent_got(
        &built,
        "the config update that enables the web collectors",
        mark,
        web_config(true),
    )
    .await;
    // the stream itself carries the sections the flags asked for, and no other
    let event = data_json(&stream.expect_event("the first event", STEP).await);
    assert_eq!(event.get("webStats").is_some(), web, "{query}: {event}");
    assert_eq!(
        event.get("streamWeb").is_some(),
        stream_web,
        "{query}: {event}"
    );
    // the stream goes: after the debounce the collectors are switched off again
    let leave_mark = agent.mark();
    let left_at = Instant::now();
    drop(stream);
    agent_got(
        &built,
        "the config update that disables the web collectors",
        leave_mark,
        web_config(false),
    )
    .await;
    assert!(
        left_at.elapsed() >= Duration::from_millis(4500),
        "the collectors were stopped {:?} after the viewer left",
        left_at.elapsed()
    );
    // and the viewer is really gone: the next one is the first again
    assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_web_stats_and_stream_web_flags_together_register_a_viewer_and_release_it_on_drop() {
    web_flags_drive_the_web_collectors("includeWebStats=true&includeStreamWeb=true", true, true)
        .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_include_web_stats_alone_registers_a_viewer_and_releases_it_on_drop() {
    web_flags_drive_the_web_collectors("includeWebStats=true", true, false).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_include_stream_web_alone_registers_a_viewer_and_releases_it_on_drop() {
    web_flags_drive_the_web_collectors("includeStreamWeb=true", false, true).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_web_collectors_stay_on_until_the_last_of_two_web_viewers_leaves() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_cluster_collectors(server, vec!["cpu".to_string()])
        .await;
    // the Web Stats page and the Stream Web page open at the same time
    let mark = agent.mark();
    let web = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
    agent_got(&built, "the web collectors on", mark, web_config(true)).await;
    let stream_web = open_sse(&built, Who::Viewer, &live_with("includeStreamWeb=true")).await;
    // the second viewer pushed nothing new: the collectors are on already
    tokio::time::sleep(Duration::from_millis(300)).await;
    let listed = |listed: bool| {
        agent
            .received_since(mark)
            .iter()
            .filter(|r| web_config(listed)(r).is_some())
            .count()
    };
    assert_eq!((listed(true), listed(false)), (1, 0));
    // the first one leaves: the second still holds them, however long the debounce takes
    drop(web);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        (listed(true), listed(false)),
        (1, 0),
        "stopped under a viewer"
    );
    // the last one leaves: now they stop
    let leave_mark = agent.mark();
    drop(stream_web);
    agent_got(
        &built,
        "the web collectors off",
        leave_mark,
        web_config(false),
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_web_flags_of_a_caller_the_route_refuses_register_no_viewer() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let hub = built.app.state.agent_hub.clone();
    let server = built.fixture.as_ref().unwrap().id("server_id");
    hub.set_cluster_collectors(server, vec!["cpu".to_string()])
        .await;
    let mark = agent.mark();
    let addr = built.socket().await.addr();
    // an outsider (403 before anything is registered) and no token at all (401)
    let path = resolve(
        &built,
        &live_with("includeWebStats=true&includeStreamWeb=true"),
    );
    let outsider = sse_open(addr, &path, &auth(&built, Who::Outsider)).await;
    assert_eq!(outsider.head.status, StatusCode::FORBIDDEN);
    let anonymous = sse_open(addr, &path, &[]).await;
    assert_eq!(anonymous.head.status, StatusCode::UNAUTHORIZED);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        agent
            .received_since(mark)
            .iter()
            .all(|r| !matches!(r, Received::ConfigUpdate { .. })),
        "a refused caller made the hub push a config"
    );
    // nothing is held: the next viewer is the first
    assert_eq!(hub.increment_viewers(server, "web_stats").await, 1);
}

// ---- VEZHA-155 QA: the web collectors through the real backend and the fake agent ----

/// The `active_collectors` of every config update in `received` that a viewer or a refused caller CAUSED, oldest
/// first. The policy loop pushes the STANDING config of every connected agent again every 30 s, whether or not
/// anything changed (`policy.rs`: `push_collection_config` after each refresh, then the `PolicyUpdate`; VEZHA-36 O6d,
/// F-1 of the O6c QA: `[10]` at 30.1 s and 60.1 s after the connection of an agent nobody watches), and a test whose
/// window holds a tick would read that push as one more list (`[[10, 3], [10, 1, 3]]` for `[[10, 1, 3]]`). The tick's
/// config push is the config update that a `PolicyUpdate` directly follows, and it is left out BY THAT, not by what
/// it says: a list that is pushed twice by two callers stays twice (the tests that say "each change is sent once"
/// still say it), and a refused caller that started a collector still adds its list.
fn config_lists(received: Vec<Received>) -> Vec<Vec<i32>> {
    let mut lists = Vec::new();
    let mut config_before = false;
    for message in received {
        match message {
            Received::ConfigUpdate { active_collectors } => {
                lists.push(active_collectors);
                config_before = true;
            }
            Received::PolicyUpdate => {
                if config_before {
                    lists.pop();
                }
                config_before = false;
            }
            _ => config_before = false,
        }
    }
    lists
}

/// A tick of the policy loop falls in the window that starts at `mark`, with certainty: the clock is moved past the
/// interval and the `PolicyUpdate` of the tick is waited for, so that what a test asserts about the window holds
/// because the tick's push is no news (`config_lists`), not because no tick happened to come. The wait is the bound of
/// a tick that overran (`SESSION_TICK_TIMEOUT`-sized database steps on a starved runner give up and send nothing) plus
/// the 30 s of the next, natural tick.
async fn a_policy_tick_falls_in_the_window(built: &Built, mark: usize) {
    let_the_watchdog_run().await;
    let agent = built.agent.as_ref().expect("a fake agent");
    let what = "the policy update of a tick of the policy loop";
    let tick = Duration::from_secs(45);
    agent
        .wait_for(what, mark, tick, |r| {
            matches!(r, Received::PolicyUpdate).then_some(())
        })
        .await;
}

/// The cluster's policy lists exactly `names` (the saved collectors): in the hub now, and in the
/// database, so that the 30 s policy refresh of the ingress, which re-reads it, keeps it that way.
async fn set_cluster_policy(built: &Built, names: &[&str]) {
    let fixture = built.fixture.as_ref().unwrap();
    let json = serde_json::to_string(names).unwrap();
    run_sql(
        built,
        "the cluster's saved collectors",
        &format!(
            "UPDATE clusters SET enabled_collectors_json = '{json}' WHERE id = '{}'",
            fixture.id("cluster_id")
        ),
    )
    .await;
    built
        .app
        .state
        .agent_hub
        .set_cluster_collectors(
            fixture.id("server_id"),
            names.iter().map(|n| n.to_string()).collect(),
        )
        .await;
}

/// Waits until the agent has been sent a config whose list is `expected` after `mark` and returns
/// how long it took.
async fn agent_config_is(built: &Built, mark: usize, expected: &[i32]) -> Duration {
    let started = Instant::now();
    let expected = expected.to_vec();
    agent_got(
        built,
        &format!("the config update {expected:?}"),
        mark,
        move |r| match r {
            Received::ConfigUpdate { active_collectors } if *active_collectors == expected => {
                Some(())
            }
            _ => None,
        },
    )
    .await;
    started.elapsed()
}

/// The hub owes nothing: every viewer of the fixture's server has left (the server noticed each closed stream: up to one event tick,
/// 1 s, more on a loaded runner, and a leave is a task of its own) and no stop debounce is pending (a debounce leaves the map after its
/// push has been sent). The viewers are read BEFORE the map: a leave takes the count down and registers its debounce under one hold
/// of the debounce lock, so a count of 0 followed by an empty map is not a leave that has not registered yet (VEZHA-36 O6c, hosted run
/// 47159804092). Sent is not read: the agent's own log is synchronised by a barrier viewer, see the test that uses it. Bounded.
async fn wait_for_quiet_hub(built: &Built) {
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = &built.app.state.agent_hub;
    let quiet_by = Instant::now() + Duration::from_secs(60);
    loop {
        if hub.viewers_held(server).await == 0 && hub.pending_stop_debounces().await == 0 {
            return;
        }
        assert!(
            Instant::now() < quiet_by,
            "the hub is not quiet 60 s after the last stream closed: {} viewers held, {} stop debounces pending",
            hub.viewers_held(server).await,
            hub.pending_stop_debounces().await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

const FEATURE_CPU: i32 = 10;
const FEATURE_CONTAINERS: i32 = 2;
const FEATURE_PROCESSES: i32 = 1;
const FEATURE_SERVICES: i32 = 3;

/// A web viewer that goes and comes back WITHIN the 5 s debounce is never switched off, whichever of
/// the two orders the server sees the close and the new connection in; the collectors stop once,
/// after the last stream.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_a_web_viewer_that_comes_back_within_the_debounce_never_stops_the_collectors() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    set_cluster_policy(&built, &["cpu"]).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let first = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
    agent_config_is(&built, mark, &[FEATURE_CPU, WEB_COLLECTORS]).await;
    drop(first);
    // back before the debounce can have run out (the server needs up to one event tick, 1 s,
    // to see the close; the debounce counts from there)
    tokio::time::sleep(Duration::from_millis(500)).await;
    let second = open_sse(&built, Who::Viewer, &live_with("includeStreamWeb=true")).await;
    // well past the debounce of the first stream: nothing switched the collectors off
    tokio::time::sleep(Duration::from_secs(7)).await;
    let lists = config_lists(agent.received_since(mark));
    assert!(
        lists.iter().all(|l| l.contains(&WEB_COLLECTORS)),
        "the collectors were stopped under a viewer: {lists:?}"
    );
    // the last stream goes: they stop, once
    let leave = agent.mark();
    drop(second);
    agent_config_is(&built, leave, &[FEATURE_CPU]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        config_lists(agent.received_since(leave)),
        vec![vec![FEATURE_CPU]]
    );
}

/// A web viewer that comes back AFTER the debounce finds the collectors off and switches them on
/// again: on, off, on, off (nothing extra, nothing missing).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_a_web_viewer_that_comes_back_after_the_debounce_switches_the_collectors_on_again() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    set_cluster_policy(&built, &["cpu"]).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let first = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
    agent_config_is(&built, mark, &[FEATURE_CPU, WEB_COLLECTORS]).await;
    drop(first);
    agent_config_is(&built, mark, &[FEATURE_CPU]).await;
    let second = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
    drop(second);
    let last = agent.mark();
    // (the second one's own off follows its debounce)
    agent_config_is(&built, last, &[FEATURE_CPU]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        config_lists(agent.received_since(mark)),
        vec![
            vec![FEATURE_CPU, WEB_COLLECTORS],
            vec![FEATURE_CPU],
            vec![FEATURE_CPU, WEB_COLLECTORS],
            vec![FEATURE_CPU]
        ]
    );
}

/// The web viewers and the other on-demand viewers do not disturb each other on any path of the
/// guard, including a stream that holds several kinds: dropping one stream releases exactly the
/// kinds it registered. The agent is sent each change once: nothing for a second viewer of a kind
/// already held, and the web collectors come and go without touching the containers.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_web_and_containers_viewers_do_not_release_or_start_each_others_collectors() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    set_cluster_policy(&built, &["cpu"]).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    // 1. a web page: web on
    let web = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
    // 2. a stream that holds containers AND web (a second web viewer: no push for web); containers on
    let both = open_sse(
        &built,
        Who::Viewer,
        &live_with("includeContainers=true&includeStreamWeb=true&includeWebStats=true"),
    )
    .await;
    // 3. a containers page (a second containers viewer: no push)
    let containers = open_sse(&built, Who::Viewer, &live_with("includeContainers=true")).await;
    // 4. a process viewer rides on top: processes on
    let processes = open_sse(&built, Who::Viewer, &live_with("includeProcesses=true")).await;
    // the stream of two kinds goes: web 2 -> 1, containers 2 -> 1; nothing may be pushed
    drop(both);
    // (the server sees the close at its next event, within 1 s)
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // the web page goes: web 1 -> 0; after the debounce web is off, containers and processes stay
    drop(web);
    agent_config_is(
        &built,
        mark,
        &[FEATURE_CPU, FEATURE_PROCESSES, FEATURE_CONTAINERS],
    )
    .await;
    // the process viewer goes: processes off, containers stay
    drop(processes);
    agent_config_is(&built, mark, &[FEATURE_CPU, FEATURE_CONTAINERS]).await;
    // the last containers page goes: containers off
    drop(containers);
    agent_config_is(&built, mark, &[FEATURE_CPU]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        config_lists(agent.received_since(mark)),
        vec![
            vec![FEATURE_CPU, WEB_COLLECTORS],
            vec![FEATURE_CPU, FEATURE_CONTAINERS, WEB_COLLECTORS],
            vec![
                FEATURE_CPU,
                FEATURE_PROCESSES,
                FEATURE_CONTAINERS,
                WEB_COLLECTORS
            ],
            vec![FEATURE_CPU, FEATURE_PROCESSES, FEATURE_CONTAINERS],
            vec![FEATURE_CPU, FEATURE_CONTAINERS],
            vec![FEATURE_CPU],
        ]
    );
}

/// A cluster whose policy already lists the web collectors keeps them listed ONCE through every
/// viewer change (the agent must never be told to stop them, nor sent the number twice), whether
/// the cluster saved its collectors or never did (no list at all = everything).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_a_cluster_that_runs_the_web_collectors_anyway_keeps_them_listed_once() {
    let system = [10, 11, 12, 13, 14, 15];
    for (saved, expected_base) in [
        // saved with the web collectors
        (
            Some(vec!["cpu", "web_stats"]),
            vec![FEATURE_CPU, WEB_COLLECTORS],
        ),
        // never saved: the default, everything
        (None, [system.to_vec(), vec![WEB_COLLECTORS]].concat()),
    ] {
        let (built, _dirs) = agent_app(AgentScript::Obliging).await;
        if let Some(names) = &saved {
            set_cluster_policy(&built, names).await;
        }
        let agent = built.agent.as_ref().unwrap();
        let mark = agent.mark();
        let stream = open_sse(&built, Who::Viewer, &live_with("includeWebStats=true")).await;
        agent_config_is(&built, mark, &expected_base).await;
        drop(stream);
        // the viewer's departure pushes the same list again: the web collectors are still listed
        let leave = agent.mark();
        let after = agent_config_is(&built, leave, &expected_base).await;
        assert!(
            after >= Duration::from_millis(3000),
            "{saved:?}: pushed {after:?} after the drop"
        );
        for list in config_lists(agent.received_since(mark)) {
            assert_eq!(
                list.iter().filter(|f| **f == WEB_COLLECTORS).count(),
                1,
                "{saved:?}: {list:?}"
            );
            assert_eq!(list, expected_base, "{saved:?}");
        }
    }
}

/// Who may start the web collectors: exactly who may start the containers collector (the route's
/// membership check; every member role, and a platform admin, and the owner), and nobody else (an
/// outsider 403, no token 401, an unknown server 404 push nothing). Recorded for VEZHA-155: a
/// Viewer-role member can start them on a host whose policy left them out, like the others.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_every_member_role_may_start_the_web_collectors_like_the_containers_one_and_nobody_else()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    set_cluster_policy(&built, &["cpu"]).await;
    let agent = built.agent.as_ref().unwrap();
    for who in [
        Who::Viewer,
        Who::Manager,
        Who::ClusterAdmin,
        Who::Owner,
        Who::Admin,
    ] {
        let mark = agent.mark();
        let web = open_sse(&built, who, &live_with("includeWebStats=true")).await;
        agent_config_is(&built, mark, &[FEATURE_CPU, WEB_COLLECTORS]).await;
        let containers = open_sse(&built, who, &live_with("includeContainers=true")).await;
        agent_config_is(
            &built,
            mark,
            &[FEATURE_CPU, FEATURE_CONTAINERS, WEB_COLLECTORS],
        )
        .await;
        drop(web);
        drop(containers);
        agent_config_is(&built, mark, &[FEATURE_CPU]).await;
        // (the config above is the first of the two stop pushes of the round, or even a late one of
        // the round before: the round is over when the hub is quiet)
        wait_for_quiet_hub(&built).await;
    }
    // The hub is quiet (every viewer left, every stop debounce pushed and gone) ... but a debounce
    // leaves the map after its push has been SENT, not read: an empty map says the hub has sent its
    // last stop push, not that the agent has read it (VEZHA-36 O6c, hosted run 47159804092:
    // `[[10], [10, 1]]` instead of `[[10, 1]]`; reproduced at 1 cpu under load as `[[10], [10, 1]]`
    // and `[[10], [10], [10, 1]]`, and, with the wait on the map alone, as two stops that came after
    // the barrier because the server had not noticed the closed streams yet when the map was read).
    // The agent's stream is one ordered stream and the hub has sent every owed stop push before it
    // sends the config of a viewer that joins now, so a viewer of a feature none of the refused
    // requests asks for (services), whose config the agent has read, is a barrier behind which every
    // earlier push is already in the agent's log: the mark of the refused callers' window is taken
    // after it, and the barrier's own viewer stays until the end so that no stop of its own can
    // fall in the window.
    let before_barrier = agent.mark();
    let barrier = open_sse(&built, Who::Owner, &live_with("includeServices=true")).await;
    agent_config_is(&built, before_barrier, &[FEATURE_CPU, FEATURE_SERVICES]).await;
    // the refused: no config at all
    let mark = agent.mark();
    let addr = built.socket().await.addr();
    let web = resolve(&built, &live_with("includeWebStats=true"));
    let containers = resolve(&built, &live_with("includeContainers=true"));
    let unknown = resolve(
        &built,
        "/api/clusters/{cluster_id}/servers/00000000-0000-4000-8000-00000000dead/live-telemetry?includeWebStats=true",
    );
    for path in [&web, &containers] {
        let denied = sse_open(addr, path, &auth(&built, Who::Outsider)).await;
        assert_eq!(denied.head.status, StatusCode::FORBIDDEN, "{path}");
        let anonymous = sse_open(addr, path, &[]).await;
        assert_eq!(anonymous.head.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let missing = sse_open(addr, &unknown, &auth(&built, Who::Owner)).await;
    assert_eq!(missing.head.status, StatusCode::NOT_FOUND);
    // Instead of a fixed sleep: a barrier on the agent's one ordered stream. A refused caller's
    // push (the hub sends it before the handler answers) is logged before the config this
    // legitimate processes viewer (a feature none of the refused requests asks for) makes the hub
    // push; so when that config is in the log, everything owed to the refused callers is too.
    // A tick of the policy loop pushes the standing config in this window, as one fell in it at 35 to 47 s on the
    // hosted runner (`[[10, 3], [10, 1, 3]]`): here one does, certainly, and `config_lists` leaves its push out.
    a_policy_tick_falls_in_the_window(&built, mark).await;
    let sentinel = open_sse(&built, Who::Owner, &live_with("includeProcesses=true")).await;
    agent_config_is(
        &built,
        mark,
        &[FEATURE_CPU, FEATURE_PROCESSES, FEATURE_SERVICES],
    )
    .await;
    assert_eq!(
        config_lists(agent.received_since(mark)),
        vec![vec![FEATURE_CPU, FEATURE_PROCESSES, FEATURE_SERVICES]],
        "a refused caller made the hub push a config"
    );
    drop(sentinel);
    drop(barrier);
}

/// `(command, count)` of the TerminalCommand rows, oldest first.
async fn typed_commands(built: &Built) -> String {
    scalar(
        built,
        "SELECT COALESCE(string_agg(metadata->>'command', '|' ORDER BY created_at), '') FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_parser_edits_the_line_like_a_terminal_would() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let lines: [(&[u8], &str); 8] = [
        (&b"ab\x7fc\r"[..], "ac"),       // DEL erases the last character
        (&b"ab\x08c\r"[..], "ac"),       // so does BS
        (&b"secret\x03ok\r"[..], "ok"),  // Ctrl+C drops the line typed so far
        (&b"\x1b[Als\r"[..], "ls"),      // a cursor key is not text
        (&b"\x1b[1;5Cpwd\r"[..], "pwd"), // a CSI sequence with parameters
        (&b"\x1bOPid\r"[..], "id"),      // an SS3 sequence (F1)
        (&b"a\tb\r"[..], "ab"),          // Tab (completion) is ignored
        (&b"\x1b[200~echo hi\x1b[201~\r"[..], "echo hi"), // bracketed paste markers are stripped
    ];
    let mut expected = Vec::new();
    for (index, (typed, stored)) in lines.iter().enumerate() {
        ws.send_binary(typed).await;
        expected.push(*stored);
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
            &(index + 1).to_string(),
        )
        .await;
    }
    // blank lines, and bytes that are not printable ASCII, store nothing: the
    // next real line is the very next row
    ws.send_binary(b"   \r").await;
    ws.send_binary(b"\xc3\xa9\r").await;
    ws.send_binary(b"after\r").await;
    expected.push("after");
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        &expected.len().to_string(),
    )
    .await;
    assert_eq!(typed_commands(&built).await, expected.join("|"));
}

/// VEZHA-156: a block pasted in ONE WebSocket frame is stored as one row per line the shell would
/// run (CR, LF and CRLF all end a line), in order; the unterminated tail waits for the next frame;
/// a CRLF cut between two frames is one terminator; empty lines store nothing; the edit rules of
/// the parser (backspace, Ctrl+C, escape sequences) apply inside every line of the block.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_stores_one_row_per_line_of_a_pasted_block() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    // (frame, the rows the frame adds)
    let frames: [(&[u8], &[&str]); 11] = [
        (&b"ls\rrm -rf /tmp/x\r"[..], &["ls", "rm -rf /tmp/x"]), // the ticket's block, CR
        (&b"a\nb\n"[..], &["a", "b"]),                           // LF
        (&b"c\r\nd\r\n"[..], &["c", "d"]),                       // CRLF
        (&b"e\rf\ng\r\nh\r"[..], &["e", "f", "g", "h"]),         // mixed
        (&b"i\rj"[..], &["i"]),                                  // the tail "j" stays pending
        (&b"k\r"[..], &["jk"]),                                  // ... and joins the next frame
        (&b"\r\r\n\n   \rl\r\n\r\n"[..], &["l"]),                // empty lines store nothing
        (&b"m\r"[..], &["m"]),                                   // a CRLF cut between two frames:
        (&b"\nn\r"[..], &["n"]),                                 // one terminator, no extra row
        (&b"ab\x7fc\rx\x03y\r\x1b[Az\r"[..], &["ac", "y", "z"]), // edits apply per line
        (&b"\x1b[200~p\rq\r\x1b[201~"[..], &["p", "q"]),         // bracketed paste markers
    ];
    let mut expected: Vec<&str> = Vec::new();
    for (frame, rows) in frames {
        ws.send_binary(frame).await;
        expected.extend_from_slice(rows);
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
            &expected.len().to_string(),
        )
        .await;
    }
    assert_eq!(typed_commands(&built).await, expected.join("|"));
}

/// VEZHA-156 QA: what a reader of the audit log (`GET /api/clusters/{id}/audit`, what the audit
/// view of the frontend lists) sees of a pasted block: one `TerminalCommand` row per line, each
/// with the SAME shape as before (`resourceType` Server, metadata `{command, user_email}`, no new
/// field), newest first like every row, so a prefix search (`^rm`) finds the second line, which
/// the merged row `lsrm -rf /tmp/x` hid.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_the_audit_api_lists_one_row_per_pasted_line_in_the_known_shape() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    ws.send_binary(b"ls\rrm -rf /tmp/x\r").await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    let response = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit",
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let body = response.json();
    let items = body["items"].as_array().expect("items");
    // (the fixture has audit rows of its own: only the terminal ones are looked at)
    let actions: Vec<&str> = items
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .filter(|a| a.starts_with("Terminal"))
        .collect();
    assert_eq!(
        actions,
        [
            "TerminalClose",
            "TerminalCommand",
            "TerminalCommand",
            "TerminalOpen"
        ]
    );
    let commands: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["action"] == "TerminalCommand")
        .collect();
    assert_eq!(commands[0]["metadata"]["command"], "rm -rf /tmp/x");
    assert_eq!(commands[1]["metadata"]["command"], "ls");
    for row in &commands {
        let mut keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "action",
                "actorId",
                "actorType",
                "createdAt",
                "id",
                "ip",
                "metadata",
                "resourceId",
                "resourceType"
            ]
        );
        assert_eq!(row["resourceType"], "Server");
        let mut meta: Vec<&str> = row["metadata"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        meta.sort_unstable();
        assert_eq!(meta, ["command", "user_email"]);
    }
    // a prefix search, as the audit view's reader would run it, finds the hidden line
    let by_prefix = commands
        .iter()
        .filter(|r| r["metadata"]["command"].as_str().unwrap().starts_with("rm"))
        .count();
    assert_eq!(by_prefix, 1);
}

/// The TerminalCommand rows, oldest first, as a list (the separator is a control byte the
/// parser can never store).
async fn typed_rows(built: &Built) -> Vec<String> {
    let joined = scalar(
        built,
        "SELECT COALESCE(string_agg(metadata->>'command', chr(1) ORDER BY created_at), '') FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await;
    if joined.is_empty() {
        Vec::new()
    } else {
        joined.split('\u{1}').map(str::to_string).collect()
    }
}

/// The rows of the terminal audit written so far (the progress of a test that writes hundreds of
/// rows one insert at a time: the rows of a session are written in order by one task, that is
/// the price of the order, and the time it takes is the host's, not the test's).
const COMMAND_ROWS: &str = "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'";

/// Sends one frame and waits until the rows are `expected` long (a frame that adds no row is
/// followed by a barrier line, see the callers: the writer is ordered, so a row that is not
/// there when the barrier is there never comes).
async fn send_and_wait(ws: &mut WsClient, built: &Built, frame: &[u8], expected: usize) {
    ws.send_binary(frame).await;
    wait_for_count(
        built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        &expected.to_string(),
    )
    .await;
}

/// The metadata of the TerminalCommand rows, oldest first, parsed.
async fn typed_metadata(built: &Built) -> Vec<serde_json::Value> {
    let joined = scalar(
        built,
        "SELECT COALESCE(string_agg(metadata::text, chr(1) ORDER BY created_at), '') FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await;
    joined
        .split('\u{1}')
        .filter(|row| !row.is_empty())
        .map(|row| serde_json::from_str(row).expect("a JSON metadata"))
        .collect()
}

/// VEZHA-205 slice 1, the whole path of the local relay: the agent reports the echo mode of its
/// PTY (`TerminalData.input_mode`) on ordinary data frames, the hub records it for the session
/// (only from the owning stream), and the audit parser keeps what is typed at a secret-style
/// prompt out of the log. The bytes the browser receives are exactly the agent's (the field is
/// never relayed), and no byte of the password is in ANY audit row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_echo_mode_keeps_a_secret_typed_at_a_prompt_out_of_the_log() {
    const ECHO: i32 = 1;
    const NO_ECHO: i32 = 2;
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let agent = built.agent.as_ref().expect("a fake agent");
    // a shell prompt, echo on: a command is recorded as typed
    agent.send_terminal_with_mode(&session, b"$ ", ECHO).await;
    assert_eq!(expect_binary(&mut ws, "the prompt").await, b"$ ");
    ws.send_binary(b"sudo -k true\r").await;
    wait_for_count(&built, COMMAND_ROWS, "1").await;
    // sudo asks for a password: ECHO off. The browser got the prompt, nothing else
    agent
        .send_terminal_with_mode(&session, b"[sudo] password for op: ", NO_ECHO)
        .await;
    assert_eq!(
        expect_binary(&mut ws, "the password prompt").await,
        b"[sudo] password for op: "
    );
    ws.send_binary(b"correct-horse-battery\r").await;
    wait_for_count(&built, COMMAND_ROWS, "2").await;
    // the mode goes back on a frame with no data (the mode-change frame of the design)
    agent.send_terminal_with_mode(&session, b"", ECHO).await;
    assert!(
        expect_binary(&mut ws, "the mode-change frame")
            .await
            .is_empty(),
        "an empty frame is the keepalive it always was"
    );
    ws.send_binary(b"ls\r").await;
    wait_for_count(&built, COMMAND_ROWS, "3").await;
    assert_eq!(
        typed_rows(&built).await,
        ["sudo -k true", "[input not recorded: echo off]", "ls"]
    );
    let meta = typed_metadata(&built).await;
    assert_eq!(meta[0]["input_mode"], "echo");
    assert_eq!(
        meta[1],
        serde_json::json!({
            "command": "[input not recorded: echo off]",
            "redacted": "echo_off",
            "len_class": "17-32",
            "input_mode": "no_echo",
            "user_email": meta[1]["user_email"],
        })
    );
    // no byte of the secret is stored anywhere in the audit log
    for needle in ["correct", "horse", "battery"] {
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM audit_log WHERE metadata::text LIKE '%{needle}%'"
                )
            )
            .await,
            "0",
            "{needle}"
        );
    }
}

/// VEZHA-205 QA-fix batch (F1/F2), the whole path: the head of a password typed BEFORE the prompt
/// reached the backend (the PTY read it as part of the same kernel line, with the echo already
/// off) is part of the secret. The Enter that arrives while the mode is NO_ECHO redacts the whole
/// line: the row is the marker alone, the length class is that of the whole line, and no byte of
/// the head is stored anywhere. A line that is still open when the mode flips back is no row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_the_head_of_a_password_typed_before_the_prompt_is_redacted_with_it()
{
    const ECHO: i32 = 1;
    const NO_ECHO: i32 = 2;
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let agent = built.agent.as_ref().expect("a fake agent");
    agent.send_terminal_with_mode(&session, b"$ ", ECHO).await;
    assert_eq!(expect_binary(&mut ws, "the prompt").await, b"$ ");
    ws.send_binary(b"sudo -k true\r").await;
    wait_for_count(&built, COMMAND_ROWS, "1").await;
    // the user types the first characters of a password before the prompt turns the echo off
    ws.send_binary(b"canaryHEAD").await;
    agent
        .send_terminal_with_mode(&session, b"[sudo] password for op: ", NO_ECHO)
        .await;
    assert_eq!(
        expect_binary(&mut ws, "the password prompt").await,
        b"[sudo] password for op: "
    );
    ws.send_binary(b"-tail-ZQXJ\r").await;
    wait_for_count(&built, COMMAND_ROWS, "2").await;
    assert_eq!(
        typed_rows(&built).await,
        ["sudo -k true", "[input not recorded: echo off]"]
    );
    let meta = typed_metadata(&built).await;
    assert_eq!(
        meta[1]["len_class"], "17-32",
        "head and tail, 20 characters"
    );
    assert_eq!(meta[1]["input_mode"], "no_echo");
    for needle in ["canary", "canaryHEAD", "-tail-", "ZQXJ"] {
        assert_eq!(
            scalar(
                &built,
                &format!(
                    "SELECT count(*)::text FROM audit_log WHERE metadata::text LIKE '%{needle}%'"
                )
            )
            .await,
            "0",
            "{needle}"
        );
    }
}

/// VEZHA-205 slice 1, the compatibility half: an agent that reports no mode (every fielded agent)
/// gets the audit of before. The rows are recorded as typed and have the shape of before, exactly
/// `{command, user_email}`: while no agent reports a mode nothing a reader of the audit log sees
/// has changed.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_an_agent_that_reports_no_mode_is_audited_as_before() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let agent = built.agent.as_ref().expect("a fake agent");
    agent
        .send_terminal(&session, b"[sudo] password for op: ", 1)
        .await;
    assert_eq!(
        expect_binary(&mut ws, "the password prompt").await,
        b"[sudo] password for op: "
    );
    ws.send_binary(b"sudo -k true\rhunter2\r").await;
    wait_for_count(&built, COMMAND_ROWS, "2").await;
    assert_eq!(typed_rows(&built).await, ["sudo -k true", "hunter2"]);
    for row in typed_metadata(&built).await {
        let mut keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["command", "user_email"], "the row of before");
    }
}

/// VEZHA-205: a browser cannot set the mode. What the agent reported stays whatever the browser
/// sends, input that looks like a mode included: the password typed after an agent-reported
/// echo-off prompt is still redacted.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_what_a_browser_sends_cannot_change_the_reported_mode() {
    const NO_ECHO: i32 = 2;
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let agent = built.agent.as_ref().expect("a fake agent");
    agent
        .send_terminal_with_mode(&session, b"Password: ", NO_ECHO)
        .await;
    assert_eq!(expect_binary(&mut ws, "the prompt").await, b"Password: ");
    // the browser tries every way it has to say "echo is on" (binary, text, resize JSON)
    ws.send_binary(b"input_mode=1\r").await;
    ws.send_binary(b"\x1b[?12h\x1b[8;24;80t\r").await; // ends an empty line: no row
    ws.send_binary(b"{\"input_mode\":1,\"echo\":true}\r").await;
    wait_for_count(&built, COMMAND_ROWS, "2").await;
    ws.send_binary(b"s3cret-typed-by-the-user\r").await;
    wait_for_count(&built, COMMAND_ROWS, "3").await;
    assert_eq!(
        typed_rows(&built).await,
        [
            "[input not recorded: echo off]",
            "[input not recorded: echo off]",
            "[input not recorded: echo off]"
        ]
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE metadata::text LIKE '%s3cret%' OR metadata::text LIKE '%input_mode=1%'"
        )
        .await,
        "0"
    );
}

/// VEZHA-156 QA: a line over the hard cap (memory safety, 4096 since VEZHA-206; it was 8 KiB) is
/// cut into rows of at most the cap, each but the last one marked, the pending tail of a frame
/// without a newline never grows past the cap, and no typed byte is lost. VEZHA-206: the line has
/// a budget of `TERMINAL_AUDIT_LINE_ROWS` rows, so the paste of 1 MB ends at 15 cut rows (the
/// rest of the line, past the budget, is dropped by the Ctrl+C here).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_cuts_a_line_over_the_cap_and_keeps_every_byte() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let cap = TERMINAL_AUDIT_LINE_CAP;
    let marker = TERMINAL_AUDIT_CUT_MARKER;
    // the rows of a line of `text` within the budget: cap-sized parts, each but the last marked
    let cut_rows = |text: &str| -> Vec<String> {
        let parts: Vec<&str> = text
            .as_bytes()
            .chunks(cap)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let last = parts.len() - 1;
        parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if i < last {
                    format!("{p}{marker}")
                } else {
                    p.to_string()
                }
            })
            .collect()
    };
    // 20000 bytes in ONE frame, then the same line in 3 frames, around two normal lines
    let long = "x".repeat(20_000);
    let line_rows = cut_rows(&long).len();
    assert_eq!(line_rows, 5, "20000 / 4096");
    let mut frame = b"before\r".to_vec();
    frame.extend_from_slice(long.as_bytes());
    frame.extend_from_slice(b"\rafter\r");
    send_and_wait(&mut ws, &built, &frame, 2 + line_rows).await;
    let mut expected: Vec<String> = vec!["before".into()];
    expected.extend(cut_rows(&long));
    expected.push("after".into());
    assert_eq!(typed_rows(&built).await, expected);
    for chunk in [&long[..7000], &long[7000..14_000], &long[14_000..]] {
        ws.send_binary(chunk.as_bytes()).await;
    }
    ws.send_binary(b"\r").await;
    expected.extend(cut_rows(&long));
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        &expected.len().to_string(),
    )
    .await;
    assert_eq!(typed_rows(&built).await, expected);
    // a paste of 1 MB without any newline: the budget of the line is 16 rows, so 15 cut rows are
    // written (the buffer is cut, not grown) and the 16th row, and the rest of the line, are
    // dropped by Ctrl+C
    let before = expected.len();
    ws.send_binary(&vec![b'z'; 1_000_000]).await;
    ws.send_binary(b"\x03done\r").await;
    let rows = TERMINAL_AUDIT_LINE_ROWS - 1;
    wait_for_count(&built, COMMAND_ROWS, &(before + rows + 1).to_string()).await;
    let all = typed_rows(&built).await;
    assert_eq!(all.len(), before + rows + 1);
    assert!(
        all[before..before + rows]
            .iter()
            .all(|r| r.len() == cap + marker.len())
    );
    assert_eq!(all[before + rows], "done");
}

/// VEZHA-206: the 399,000-character line of the VEZHA-138 QA is stored as the 16 rows of its
/// budget (15 cut rows and a last row that names the 333,464 characters not stored), every row at
/// most 4096 characters and a marker, nothing of the first 64 KiB is hidden, the stored bytes of
/// the whole paste are bounded, and the audit READ of the cluster stays small (the QA's
/// Viewer-sized read of the old rows was a 403 KB body).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_stores_a_399000_character_line_in_its_budget_and_the_read_stays_small()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let cap = TERMINAL_AUDIT_LINE_CAP;
    let mut frame = "c".repeat(399_000).into_bytes();
    frame.push(b'\r');
    ws.send_binary(&frame).await;
    wait_for_count(&built, COMMAND_ROWS, &TERMINAL_AUDIT_LINE_ROWS.to_string()).await;
    let stored = typed_rows(&built).await;
    assert_eq!(stored.len(), TERMINAL_AUDIT_LINE_ROWS);
    let last = TERMINAL_AUDIT_LINE_ROWS - 1;
    for row in &stored[..last] {
        assert_eq!(
            row,
            &format!("{}{TERMINAL_AUDIT_CUT_MARKER}", "c".repeat(cap))
        );
    }
    assert_eq!(
        stored[last],
        format!(
            "{}…[truncated {} chars]",
            "c".repeat(cap),
            399_000 - TERMINAL_AUDIT_LINE_ROWS * cap
        )
    );
    assert!(stored[last].ends_with("…[truncated 333464 chars]"));
    let bytes: i64 = scalar(
        &built,
        "SELECT max(length(metadata::text))::text FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await
    .parse()
    .unwrap();
    assert!(bytes < 4_300, "the biggest stored row is {bytes} bytes");
    let total: i64 = scalar(
        &built,
        "SELECT sum(length(metadata::text))::text FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await
    .parse()
    .unwrap();
    assert!(total < 70_000, "the paste is {total} bytes in all");
    let read = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?pageSize=200",
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK);
    assert!(
        read.body.len() < 100_000,
        "the audit read is {} bytes",
        read.body.len()
    );
}

/// VEZHA-156 QA: a bare ESC followed by CR or LF (Alt+Enter) ends the escape AND the line; the
/// frame-level has_enter of the old code flushed the line, the first VEZHA-156 version swallowed
/// the Enter.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_esc_then_enter_ends_the_line() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let frames: [(&[u8], &[&str]); 6] = [
        (&b"ls\x1b\r"[..], &["ls"]),                        // Alt+Enter
        (&b"id\x1b\n"[..], &["id"]),                        // ESC LF
        (&b"a\x1b[1;\rb\r"[..], &["a", "b"]),               // an unfinished CSI cut by Enter
        (&b"x\x1b"[..], &[]),                               // ESC at the end of a frame ...
        (&b"\rpwd\r"[..], &["x", "pwd"]),                   // ... the Enter of the next one
        (&b"ls\x1b[A\rpwd\x1b[1;5C\r"[..], &["ls", "pwd"]), // finished sequences: as before
    ];
    let mut expected: Vec<&str> = Vec::new();
    for (frame, rows) in frames {
        expected.extend_from_slice(rows);
        send_and_wait(&mut ws, &built, frame, expected.len()).await;
    }
    assert_eq!(typed_commands(&built).await, expected.join("|"));
}

/// VEZHA-156 QA: the rows of ONE session keep the typing order across frames (300 rapid frames,
/// no waiting between them) and across a 1000-line paste, and every row is written before the
/// TerminalClose row of the session.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_rows_keep_typing_order_across_frames_and_precede_the_close_row() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let started = Instant::now();
    let mut expected: Vec<String> = Vec::new();
    for i in 0..300 {
        ws.send_binary(format!("cmd{i:04}\r").as_bytes()).await;
        expected.push(format!("cmd{i:04}"));
    }
    // a 1000-line paste in one frame, LF this time
    let mut block = Vec::new();
    for i in 0..1000 {
        block.extend_from_slice(format!("paste{i:04}\n").as_bytes());
        expected.push(format!("paste{i:04}"));
    }
    ws.send_binary(&block).await;
    // and 100 more rapid frames, each carrying two lines
    for i in 0..100 {
        ws.send_binary(format!("p{i:03}a\r\np{i:03}b\r").as_bytes())
            .await;
        expected.push(format!("p{i:03}a"));
        expected.push(format!("p{i:03}b"));
    }
    // The close is sent while a BACKLOG of rows is still queued (that is what the ordering
    // assertion below is about: the relay must wait for the writer of the session), but not a
    // backlog the product's own drain cannot write. At the end of a session the relay waits for
    // the queued rows for `TERMINAL_AUDIT_DRAIN_LIMIT` (30 s) and DROPS the rest (counted and
    // logged, VEZHA-156/214), so a host whose inserts take 200 ms (fsyncs of a disk that other
    // builds share: 154 of the 1500 rows in 30 s) loses the tail of 1500 rows queued at the close
    // however long the test waits afterwards (train 2: the 120 s timeouts were this, not a slow
    // wait). So the close waits until the rows still to be written fit in half of the drain
    // limit at the rate this host has shown so far, and in any case until at most
    // `MAX_BACKLOG_AT_CLOSE` are left (a drain that long is a few seconds even on a starved
    // host, while a stall of the database for the whole 30 s, seen once at load 50 with 92 rows
    // left, drops what is queued whatever its size), watching the rows written as the progress.
    // The close row still has a queue to wait for: the assertions below are unchanged.
    const MAX_BACKLOG_AT_CLOSE: usize = 25;
    let total = expected.len();
    let drain_budget = super::TERMINAL_AUDIT_DRAIN_LIMIT.as_secs_f64() / 2.0;
    let built_ref = &built;
    let probe = probe_connection(built_ref).await;
    let probe = &probe;
    until_progress(
        "the writer to catch up far enough to take the close",
        NO_PROGRESS,
        PROGRESS_CAP,
        || async move {
            let written: usize = probe_scalar(probe, built_ref, COMMAND_ROWS)
                .await
                .parse()
                .expect("a row count");
            let rate = written as f64 / started.elapsed().as_secs_f64();
            if total - written <= ((rate * drain_budget) as usize).clamp(1, MAX_BACKLOG_AT_CLOSE) {
                Observed::Done(())
            } else {
                Observed::Pending(format!(
                    "{written} of {total} command rows written ({rate:.1} rows/s)"
                ))
            }
        },
    )
    .await;
    ws.send_close(1000, "bye").await;
    // the close row is written after the last command row (the relay waits for the writer of
    // the session), so while it is not there the movement to watch is the rows written so far
    wait_for_count_progressing(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
        Some(COMMAND_ROWS),
    )
    .await;
    eprintln!(
        "QA VEZHA-156: {} rows written in order, the close row after {:?}",
        expected.len(),
        started.elapsed()
    );
    wait_for_count(&built, COMMAND_ROWS, &expected.len().to_string()).await;
    // the typing order, across frames
    assert_eq!(typed_rows(&built).await, expected);
    // and the close row is the last row of the session: every command row is older than it
    // (the relay waits for the writer of the session before the close row is written)
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log c WHERE c.action = 'TerminalCommand' AND c.created_at > (SELECT created_at FROM audit_log WHERE action = 'TerminalClose')"
        )
        .await,
        "0",
        "no command row is newer than the close row"
    );
}

/// VEZHA-156 QA: what a disconnect does with the line being typed (it is never flushed: the
/// shell never ran it, the old code flushed on Enter only), and the rows of a block that is cut
/// by the disconnect: the complete lines are there, the unterminated tail is not.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_a_disconnect_keeps_the_complete_lines_and_drops_the_tail() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    ws.send_binary(b"ls\rrm -rf /tmp/x\rwhoam").await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    assert_eq!(typed_rows(&built).await, ["ls", "rm -rf /tmp/x"]);
}

/// VEZHA-156 QA, black box over the WebSocket: terminators in every spelling, a bracketed paste,
/// non-ASCII text (a UTF-8 character cut between two frames: the parser keeps printable ASCII
/// only, as before), every byte value once. A barrier line ends every scenario, so a row that
/// is not there when the barrier is there never comes.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_black_box_spellings_garbage_and_utf8() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let (mut ws, _session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
    let barrier = "@@";
    // every byte value once and a CR: Ctrl+C (3) clears, BS (8) erases, LF/CR end empty lines,
    // ESC (0x1b) takes the Ctrl byte 0x1c as an aborted sequence, 0x20..0x7e is one run (the
    // leading space is trimmed), DEL (0x7f) erases the `~`, 0x80..0xff are dropped
    let mut all: Vec<u8> = (0..=255u8).collect();
    all.push(b'\r');
    let printable: String = (0x21u8..0x7e).map(|b| b as char).collect();
    let scenarios: Vec<(Vec<Vec<u8>>, Vec<String>)> = vec![
        (
            vec![b"a\rb\nc\r\nd\n\re\r".to_vec()],
            ["a", "b", "c", "d", "e"].map(String::from).to_vec(),
        ),
        (
            vec![b"\x1b[200~one\ntwo\r\nthree\x1b[201~\r".to_vec()],
            ["one", "two", "three"].map(String::from).to_vec(),
        ),
        (
            vec!["caf\u{e9}\r".as_bytes().to_vec()],
            vec!["caf".to_string()],
        ),
        (
            vec![b"x\xd0".to_vec(), b"\xaf\r".to_vec()],
            vec!["x".to_string()],
        ),
        (
            vec![b"\x00\x01\x02\x04\x05\x06\x07\x0b\x0c\x0e\x0f\r\x10\x11\x1a\x1c\x1d\x1f\x80\xff\r\t \r".to_vec()],
            Vec::new(),
        ),
        (vec![all], vec![printable]),
    ];
    let mut expected: Vec<String> = Vec::new();
    for (frames, rows) in &scenarios {
        for frame in frames {
            ws.send_binary(frame).await;
        }
        expected.extend(rows.iter().cloned());
        expected.push(barrier.to_string());
        send_and_wait(
            &mut ws,
            &built,
            format!("{barrier}\r").as_bytes(),
            expected.len(),
        )
        .await;
    }
    assert_eq!(typed_rows(&built).await, expected);
}

/// VEZHA-156 QA: the NATS-tunnelled terminal path audits a pasted block, an ESC Enter and a cut
/// line the same way as the local path.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_the_nats_path_splits_a_pasted_block_like_the_local_path() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let (mut ws, _session, _start) =
        open_nats_tunnel(&built, TERMINAL_PATH, "start-terminal").await;
    let long = "y".repeat(TERMINAL_AUDIT_LINE_CAP + 5);
    let mut expected: Vec<String> = vec!["ls".into(), "rm -rf /tmp/x".into()];
    ws.send_binary(b"ls\rrm -rf /tmp/x\r").await;
    for (frame, rows) in [
        (&b"a\nb\r\nc\r"[..], vec!["a", "b", "c"]),
        (&b"alt\x1b\rnext\r"[..], vec!["alt", "next"]),
    ] {
        ws.send_binary(frame).await;
        expected.extend(rows.into_iter().map(String::from));
    }
    ws.send_binary(format!("{long}\r").as_bytes()).await;
    expected.push(format!(
        "{}{TERMINAL_AUDIT_CUT_MARKER}",
        &long[..TERMINAL_AUDIT_LINE_CAP]
    ));
    expected.push("y".repeat(5));
    ws.send_binary(b"tail-typed-without-enter").await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    assert_eq!(typed_rows(&built).await, expected);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_open_and_close_audit_rows_carry_the_user_the_server_the_cluster_and_the_client_ip()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let headers = auth(&built, Who::Owner);
    let ip = headers
        .iter()
        .find(|(n, _)| n == "x-forwarded-for")
        .unwrap()
        .1
        .clone();
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let addr = built.socket().await.addr();
    let WsOutcome::Open(mut ws, _) =
        ws_connect(addr, &resolve(&built, TERMINAL_PATH), &headers).await
    else {
        panic!("the terminal handshake was refused");
    };
    agent.session_of(8, mark).await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    let fixture = built.fixture.as_ref().unwrap();
    let email = scalar(
        &built,
        "SELECT email FROM app_users WHERE id = '{owner_user_id}'",
    )
    .await;
    for action in ["TerminalOpen", "TerminalClose"] {
        let row = scalar(
            &built,
            &format!(
                "SELECT actor_type || '|' || actor_id::text || '|' || cluster_id::text || '|' || resource_type || '|' || COALESCE(resource_id::text, '-') || '|' || COALESCE(metadata::text, '-') || '|' || COALESCE(ip, '-') FROM audit_log WHERE action = '{action}'"
            ),
        )
        .await;
        assert_eq!(
            row,
            format!(
                "User|{}|{}|Server|{}|{{\"user_email\": \"{email}\"}}|{ip}",
                fixture.id("owner_user_id"),
                fixture.id("cluster_id"),
                fixture.id("server_id"),
            ),
            "{action}"
        );
    }
}

/// VEZHA-209: the terminal rows carry the address the proxy appended, never the first entry
/// the caller wrote and never an oversized header. The server here is the real one over a
/// loopback socket (`axum::serve` with connect info), so the peer is the test's 127.0.0.1.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_rows_ignore_a_forged_first_forwarded_entry_and_an_oversized_header()
{
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let agent = built.agent.as_ref().unwrap();
    let proxy_appended = next_client_ip();
    let huge = "z".repeat(8000);
    let mut stored = Vec::new();
    // (what the caller sends in X-Forwarded-For, the row it must leave)
    for (forwarded, want) in [
        (format!("6.6.6.6, {proxy_appended}"), proxy_appended.clone()),
        // garbage as the proxy's entry: the TCP peer (the test's loopback), not the text
        (huge.clone(), "127.0.0.1".to_string()),
        ("not-an-address".to_string(), "127.0.0.1".to_string()),
    ] {
        let mut headers = auth(&built, Who::Owner);
        headers.retain(|(name, _)| name != "x-forwarded-for");
        headers.push(("x-forwarded-for".to_string(), forwarded));
        let mark = agent.mark();
        let WsOutcome::Open(mut ws, _) =
            ws_connect(addr, &resolve(&built, TERMINAL_PATH), &headers).await
        else {
            panic!("the terminal handshake was refused");
        };
        agent.session_of(8, mark).await;
        ws.send_close(1000, "bye").await;
        stored.push(want);
        let closed = stored.len().to_string();
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
            &closed,
        )
        .await;
    }
    for action in ["TerminalOpen", "TerminalClose"] {
        let rows = scalar(
            &built,
            &format!(
                "SELECT string_agg(COALESCE(ip, '-'), '|' ORDER BY created_at, id) FROM audit_log WHERE action = '{action}'"
            ),
        )
        .await;
        assert_eq!(rows, stored.join("|"), "{action}");
    }
}

/// A WebSocket handshake written byte by byte (so a header can hold bytes `ws_connect` cannot
/// send): returns the stream once the server answered `101`.
async fn raw_terminal_handshake(
    addr: std::net::SocketAddr,
    path: &str,
    bearer: &str,
    extra: &[&[u8]],
) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut bytes = format!(
        "GET {path} HTTP/1.1\r\nHost: wire\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Authorization: {bearer}\r\n"
    )
    .into_bytes();
    for line in extra {
        bytes.extend_from_slice(line);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    let mut stream = within("connect", STEP, tokio::net::TcpStream::connect(addr))
        .await
        .expect("connect");
    stream.write_all(&bytes).await.expect("write the handshake");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = within("the handshake answer", STEP, stream.read(&mut byte))
            .await
            .expect("read the handshake answer");
        assert_eq!(n, 1, "the server closed during the handshake: {head:?}");
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "not upgraded: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

/// VEZHA-209 QA: the rows of a terminal session carry the proxy's entry when the caller writes a
/// byte outside plain ASCII left of it and plants the internal header (twice, in two spellings)
/// in the handshake. A byte like that used to fail the whole header line: the proxy's entry was
/// lost and the rows held the proxy's own address.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_rows_keep_the_proxy_entry_whatever_bytes_and_internal_headers_the_handshake_carries()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let bearer = auth(&built, Who::Owner)
        .into_iter()
        .find(|(name, _)| name == "authorization")
        .expect("a bearer")
        .1;
    let path = resolve(&built, TERMINAL_PATH);
    let mut stored = Vec::new();
    for round in 0..3 {
        let proxy_entry = next_client_ip();
        let forwarded = [
            b"X-Forwarded-For: 6.6.6.6, caf\xe9, ".as_slice(),
            proxy_entry.as_bytes(),
        ]
        .concat();
        let extra: [&[u8]; 3] = [
            &forwarded,
            b"x-vezha-client-ip: 9.9.9.9",
            b"X-Vezha-Client-Ip: 9.9.9.8",
        ];
        let stream = raw_terminal_handshake(addr, &path, &bearer, &extra).await;
        stored.push(proxy_entry);
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalOpen'",
            &stored.len().to_string(),
        )
        .await;
        // the socket is dropped: the server ends the session and writes the close row
        drop(stream);
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
            &(round + 1).to_string(),
        )
        .await;
    }
    for action in ["TerminalOpen", "TerminalClose"] {
        let rows = scalar(
            &built,
            &format!(
                "SELECT string_agg(COALESCE(ip, '-'), '|' ORDER BY created_at, id) FROM audit_log WHERE action = '{action}'"
            ),
        )
        .await;
        assert_eq!(rows, stored.join("|"), "{action}");
    }
}

/// VEZHA-209 QA: the typed-line rows (`TerminalCommand`, the ones that hold what the user typed)
/// carry the same trusted address as the open and close rows, not the first forwarded entry.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_command_rows_carry_the_trusted_address() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let addr = built.socket().await.addr();
    let agent = built.agent.as_ref().unwrap();
    let proxy_entry = next_client_ip();
    let mut headers = auth(&built, Who::Owner);
    headers.retain(|(name, _)| name != "x-forwarded-for");
    headers.push((
        "x-forwarded-for".to_string(),
        format!("6.6.6.6, {proxy_entry}"),
    ));
    let mark = agent.mark();
    let WsOutcome::Open(mut ws, _) =
        ws_connect(addr, &resolve(&built, TERMINAL_PATH), &headers).await
    else {
        panic!("the terminal handshake was refused");
    };
    agent.session_of(8, mark).await;
    for line in ["ls -l\r", "whoami\r"] {
        ws.send_binary(line.as_bytes()).await;
    }
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        "2",
    )
    .await;
    let rows = scalar(
        &built,
        "SELECT string_agg(COALESCE(ip, '-'), '|' ORDER BY created_at, id) FROM audit_log WHERE action = 'TerminalCommand'",
    )
    .await;
    assert_eq!(rows, format!("{proxy_entry}|{proxy_entry}"));
}

/// VEZHA-209 QA: with no trusted hop (the production default) a terminal over a real socket
/// leaves the TCP peer in every row, whatever the handshake forges.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_rows_carry_the_socket_peer_when_no_proxy_is_trusted() {
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut state = (*built.app.state).clone();
    state.client_ip = std::sync::Arc::new(crate::client_ip::ClientIpPolicy::new(0));
    let state = std::sync::Arc::new(state);
    built.app = crate::http_harness::TestApp {
        router: crate::build_router(state.clone(), false),
        state,
        ..built.app
    };
    let addr = built.socket().await.addr();
    let agent = built.agent.as_ref().unwrap();
    let mut headers = auth(&built, Who::Owner);
    headers.retain(|(name, _)| name != "x-forwarded-for");
    headers.push((
        "x-forwarded-for".to_string(),
        "6.6.6.6, 7.7.7.7".to_string(),
    ));
    headers.push(("x-real-ip".to_string(), "8.8.8.8".to_string()));
    let mark = agent.mark();
    let WsOutcome::Open(mut ws, _) =
        ws_connect(addr, &resolve(&built, TERMINAL_PATH), &headers).await
    else {
        panic!("the terminal handshake was refused");
    };
    agent.session_of(8, mark).await;
    ws.send_binary(b"id\r").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
        "1",
    )
    .await;
    ws.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalClose'",
        "1",
    )
    .await;
    for action in ["TerminalOpen", "TerminalCommand", "TerminalClose"] {
        let rows = scalar(
            &built,
            &format!(
                "SELECT string_agg(COALESCE(ip, '-'), '|' ORDER BY created_at, id) FROM audit_log WHERE action = '{action}'"
            ),
        )
        .await;
        assert_eq!(rows, "127.0.0.1", "{action}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_dashboard_ignores_terminal_audit_rows() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::Plain, &dirs).await;
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "dashboard-window")
        .await
        .expect("connect");
    let fixture = built.fixture.as_ref().unwrap();
    // a terminal opened 2 h ago and one opened 30 h ago, neither closed (a session that died
    // with its process leaves exactly this): no tunnel is open, so nothing is live. Before
    // VEZHA-149 the dashboard counted the row of the last 24 hours as an active session.
    for age in ["2 hours", "30 hours"] {
        client
            .execute(
                &format!(
                    "INSERT INTO audit_log (cluster_id, actor_type, actor_id, action, resource_type, resource_id, created_at)
                     VALUES ($1, 'User', $2, 'TerminalOpen', 'Server', $3, NOW() - interval '{age}')"
                ),
                &[&fixture.id("cluster_id"), &fixture.id("owner_user_id"), &fixture.id("server_id")],
            )
            .await
            .expect("seed a terminal open row");
    }
    let addr = built.socket().await.addr();
    let WsOutcome::Open(mut dashboard, _) =
        ws_connect(addr, DASHBOARD, &auth(&built, Who::Admin)).await
    else {
        panic!("the dashboard refused a platform admin");
    };
    let WsEvent::Text(text) = dashboard.expect_data("a snapshot", STEP).await else {
        panic!("not a text frame");
    };
    let snapshot: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(snapshot["activeTerminalSessions"], 0, "{snapshot}");
    assert_eq!(snapshot["activeVncSessions"], 0, "{snapshot}");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn sse_live_telemetry_first_event_is_due_after_one_second_of_stream_time() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mut stream = open_sse(&built, Who::Viewer, LIVE).await;
    // From here the clock is paused: stream time moves only when advanced, so
    // the 1 s tick is bounded from both sides without waiting for it.
    tokio::time::pause();
    let spin = |real: Duration| async move {
        let until = std::time::Instant::now() + real;
        while std::time::Instant::now() < until {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    // let the server task start its 1 s sleep (no virtual time passes)
    spin(Duration::from_millis(150)).await;
    tokio::time::advance(Duration::from_millis(700)).await;
    let until = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < until {
        assert!(
            stream.poll_event().await.is_none(),
            "a telemetry event arrived before 1 s of stream time"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    tokio::time::advance(Duration::from_millis(500)).await;
    let until = std::time::Instant::now() + Duration::from_secs(3);
    let mut first = None;
    while first.is_none() && std::time::Instant::now() < until {
        first = stream.poll_event().await;
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    tokio::time::resume();
    let first = first.expect("no event 1.2 s of stream time after the stream opened");
    assert_eq!(data_json(&first)["seq"], 7);
}

/// The three mutating routes of VEZHA-137 with the command each one sends.
const CONTROL_ROUTES: [(&str, i32, &str); 3] = [
    (SERVICE_RESTART, 1, r#"{"service_name":"nginx.service"}"#),
    (CONTAINER_RESTART, 14, r#"{"container_id":"c0ffee0123"}"#),
    (PRUNE, 18, "{}"),
];

/// Every caller that must be refused, with the answer: the role gate of
/// VEZHA-137 (a Viewer), the membership check (an outsider) and the account
/// checks (blocked, deleted), which stay as they were.
const CONTROL_DENIED: [(Who, &str); 4] = [
    (Who::Viewer, "0x000B000A"),
    (Who::Outsider, "0x00030022"),
    (Who::Blocked, "0x00010017"),
    (Who::Deleted, "0x00010016"),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn control_routes_need_the_manager_role_and_a_denied_caller_sends_the_agent_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    for (path, command_type, params) in CONTROL_ROUTES {
        // Denied: the answer is 403 and the agent, which answers every command
        // it gets, was sent NOTHING. (Before VEZHA-137 the Viewer's call was a
        // 200 that had made the agent run the command.)
        for (who, code) in CONTROL_DENIED {
            let mark = agent.mark();
            let response = call(&built, Some(who), "POST", path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
            assert!(
                sent_since(agent, mark).is_empty(),
                "{who:?} {path}: a refused call reached the agent: {:?}",
                sent_since(agent, mark)
            );
        }
        let viewer = call(&built, Some(Who::Viewer), "POST", path, None).await;
        assert_eq!(
            viewer.json()["error"],
            "Manager, Admin or Owner role required to control services and docker on a server"
        );
        // Manager, Admin, Owner and a platform admin keep the route: 200 and
        // exactly the one command, with its parameters.
        for who in [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin] {
            let mark = agent.mark();
            let response = call(&built, Some(who), "POST", path, None).await;
            if path == SERVICE_RESTART {
                // VEZHA-198: the agent has no service control: a caller who passes the role gate
                // gets the fixed 501 and the agent is sent nothing
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::NOT_IMPLEMENTED, Some("0x00030030")),
                    "{who:?} {path}: {}",
                    response.text()
                );
                assert!(sent_since(agent, mark).is_empty(), "{who:?} {path}");
                continue;
            }
            assert_eq!(response.status, StatusCode::OK, "{who:?} {path}");
            assert_eq!(
                response.json(),
                serde_json::json!({
                    "output": format!("agent output for command {command_type}"),
                    "success": true
                }),
                "{who:?} {path}"
            );
            let sent = sent_since(agent, mark);
            let [
                Received::Command {
                    command_type: got,
                    params: got_params,
                    ..
                },
            ] = sent.as_slice()
            else {
                panic!("{who:?} {path}: expected exactly one command, got {sent:?}");
            };
            assert_eq!(*got, command_type, "{who:?} {path}");
            assert_eq!(
                serde_json::to_value(got_params).unwrap(),
                serde_json::from_str::<serde_json::Value>(params).unwrap(),
                "{who:?} {path}"
            );
        }
    }
    // The role is decided before the rest of the request is looked at: a
    // Viewer is refused for an invalid action and for the agent's own service
    // too (no 400 / 0x0003001F that would answer instead), and still sends
    // nothing; an unknown server stays a 404 for everyone who passes sign-in.
    let mark = agent.mark();
    for path in [
        "/api/clusters/{cluster_id}/servers/{server_id}/services/nginx.service/reload",
        "/api/clusters/{cluster_id}/servers/{server_id}/services/vezha-agent.service/stop",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/kill",
    ] {
        let response = call(&built, Some(Who::Viewer), "POST", path, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000B000A")),
            "{path}: {}",
            response.text()
        );
    }
    assert!(sent_since(agent, mark).is_empty());
    let response = call(
        &built,
        Some(Who::Viewer),
        "POST",
        "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/services/nginx.service/restart",
        None,
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::NOT_FOUND,
        "{}",
        response.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn control_routes_refuse_a_viewer_before_anything_is_published_to_an_agent_on_another_node() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let relayed = || {
        built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .len()
    };
    for (path, command_type, params) in CONTROL_ROUTES {
        for (who, code) in CONTROL_DENIED {
            let before = relayed();
            let response = call(&built, Some(who), "POST", path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
            assert_eq!(
                relayed(),
                before,
                "{who:?} {path}: a refused call was relayed"
            );
        }
        let before = relayed();
        let response = call(&built, Some(Who::Manager), "POST", path, None).await;
        if path == SERVICE_RESTART {
            // VEZHA-198: answered 501 before anything is published to the other node
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::NOT_IMPLEMENTED, Some("0x00030030")),
                "{path}: {}",
                response.text()
            );
            assert_eq!(relayed(), before, "{path}: the 501 was relayed");
            continue;
        }
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: {}",
            response.text()
        );
        let relayed_now = built.nats.as_ref().unwrap().published_on("vezha.cmd.");
        assert_eq!(relayed_now.len(), before + 1, "{path}");
        assert_eq!(
            relayed_now.last().unwrap().json(),
            serde_json::json!({
                "command_type": command_type,
                "params": serde_json::from_str::<serde_json::Value>(params).unwrap()
            }),
            "{path}"
        );
    }
}

/// The container logs route (VEZHA-141): the id of a container the fixture agent reports, the
/// agent's command 15 and the parameters the backend builds (`tail` defaults to 1000).
const LOGS_COMMAND: i32 = 15;
const LOGS_PARAMS: &str = r#"{"container_id":"c0ffee0123","tail":"1000"}"#;

/// Every caller that must be refused on the logs route: the role gate of VEZHA-141 (a Manager
/// and a Viewer, 0x000B000C), the membership check (an outsider) and the account checks
/// (blocked, deleted), which stay as they were. Anonymous (401) is tested apart (no `Who`).
const LOGS_DENIED: [(Who, &str); 5] = [
    (Who::Viewer, "0x000B000C"),
    (Who::Manager, "0x000B000C"),
    (Who::Outsider, "0x00030022"),
    (Who::Blocked, "0x00010017"),
    (Who::Deleted, "0x00010016"),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_logs_need_the_admin_role_and_a_denied_caller_sends_the_agent_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    // Denied: 403 (401 for anonymous) and the agent, which answers every command it gets, was
    // sent NOTHING. (Before VEZHA-141 a Viewer's and a Manager's call was a 200 that had made the
    // agent read the container's log.)
    for (who, code) in LOGS_DENIED {
        let mark = agent.mark();
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some(code)),
            "{who:?}: {}",
            response.text()
        );
        assert!(
            sent_since(agent, mark).is_empty(),
            "{who:?}: a refused call reached the agent: {:?}",
            sent_since(agent, mark)
        );
    }
    let mark = agent.mark();
    let response = call(&built, None, "GET", CONTAINER_LOGS, None).await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::UNAUTHORIZED, Some("0x00010023")),
        "{}",
        response.text()
    );
    assert!(sent_since(agent, mark).is_empty());
    // The denial names what was refused (the remote-control text of 0x000B0009 would be wrong).
    for who in [Who::Viewer, Who::Manager] {
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(
            response.json()["error"],
            "Admin or Owner role required to read container logs on a server",
            "{who:?}"
        );
    }
    // Admin, Owner and a platform admin keep the route: 200 and exactly the one command.
    for who in [Who::ClusterAdmin, Who::Owner, Who::Admin] {
        let mark = agent.mark();
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(response.status, StatusCode::OK, "{who:?}");
        assert_eq!(
            response.json(),
            serde_json::json!({
                "output": format!("agent output for command {LOGS_COMMAND}"),
                "success": true
            }),
            "{who:?}"
        );
        let sent = sent_since(agent, mark);
        let [
            Received::Command {
                command_type: got,
                params: got_params,
                ..
            },
        ] = sent.as_slice()
        else {
            panic!("{who:?}: expected exactly one command, got {sent:?}");
        };
        assert_eq!(*got, LOGS_COMMAND, "{who:?}");
        assert_eq!(
            serde_json::to_value(got_params).unwrap(),
            serde_json::from_str::<serde_json::Value>(LOGS_PARAMS).unwrap(),
            "{who:?}"
        );
    }
    // The role is decided before the container id and `tail` are looked at (the checks of
    // VEZHA-196 come after it): a Viewer and a Manager who send an id that is not a container
    // id, or an invalid `tail`, are refused for the ROLE and still send nothing.
    let mark = agent.mark();
    for who in [Who::Viewer, Who::Manager] {
        for path in [
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged%20%24%28id%29/logs",
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs?tail=-1%3B%20all",
        ] {
            let response = call(&built, Some(who), "GET", path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some("0x000B000C")),
                "{who:?} {path}: {}",
                response.text()
            );
        }
    }
    assert!(sent_since(agent, mark).is_empty());
    // An unknown server stays a 404 for a caller below Admin (existence and membership come
    // first, as on every server route).
    let response = call(
        &built,
        Some(Who::Viewer),
        "GET",
        "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/docker/containers/c0ffee0123/logs",
        None,
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::NOT_FOUND,
        "{}",
        response.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_logs_refuse_a_manager_or_viewer_before_anything_is_published_to_an_agent_on_another_node()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let relayed = || {
        built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .len()
    };
    for (who, code) in LOGS_DENIED {
        let before = relayed();
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some(code)),
            "{who:?}: {}",
            response.text()
        );
        assert_eq!(relayed(), before, "{who:?}: a refused call was relayed");
    }
    let before = relayed();
    let response = call(&built, None, "GET", CONTAINER_LOGS, None).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(relayed(), before, "an anonymous call was relayed");
    // A refused Manager with a hostile id and tail is refused all the same.
    let response = call(
        &built,
        Some(Who::Manager),
        "GET",
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged%20%24%28id%29/logs?tail=-1%3B%20all",
        None,
    )
    .await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::FORBIDDEN, Some("0x000B000C")),
        "{}",
        response.text()
    );
    assert_eq!(relayed(), before);
    // Admin, Owner and a platform admin are relayed, one command each.
    for who in [Who::ClusterAdmin, Who::Owner, Who::Admin] {
        let before = relayed();
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{who:?}: {}",
            response.text()
        );
        let relayed_now = built.nats.as_ref().unwrap().published_on("vezha.cmd.");
        assert_eq!(relayed_now.len(), before + 1, "{who:?}");
        assert_eq!(
            relayed_now.last().unwrap().json(),
            serde_json::json!({
                "command_type": LOGS_COMMAND,
                "params": serde_json::from_str::<serde_json::Value>(LOGS_PARAMS).unwrap()
            }),
            "{who:?}"
        );
    }
}

// ---- audit rows of the sensitive allowed container actions (VEZHA-217, policy of VEZHA-142) ----

/// The `audit_log` rows of the container actions this ticket audits.
const CONTAINER_AUDIT_ROWS: &str = "SELECT count(*)::text FROM audit_log WHERE action IN \
     ('ContainerLogsRead', 'ContainerStart', 'ContainerStop', 'ContainerRestart', 'DockerImagesPrune', \
      'VncOpen', 'VncClose', 'DockerExecOpen', 'DockerExecClose')";

/// The whole `audit_log` as one text per row (every column, the metadata included).
const ALL_AUDIT_TEXT: &str =
    "SELECT COALESCE(string_agg(audit_log::text, ' | '), '') FROM audit_log";

/// Every audit row of `action`, as `metadata` JSON texts, oldest first.
async fn audit_metadata(built: &Built, action: &str) -> Vec<serde_json::Value> {
    let text = scalar(
        built,
        &format!(
            "SELECT COALESCE(json_agg(metadata::jsonb ORDER BY created_at, id)::text, '[]') \
             FROM audit_log WHERE action = '{action}'"
        ),
    )
    .await;
    serde_json::from_str(&text).expect("the metadata of the rows as JSON")
}

/// Plants a trigger that makes EVERY insert into `audit_log` fail, as a broken audit table would.
async fn plant_failing_audit_table(built: &Built) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "audit-fault")
        .await
        .expect("connect");
    client
        .batch_execute(
            "CREATE FUNCTION fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
             $f$ BEGIN RAISE EXCEPTION 'planted audit failure'; END $f$; \
             CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log \
             FOR EACH ROW EXECUTE FUNCTION fail_audit();",
        )
        .await
        .expect("plant the failing audit table");
}

async fn repair_audit_table(built: &Built) {
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "audit-fault")
        .await
        .expect("connect");
    client
        .batch_execute("DROP TRIGGER fail_audit ON audit_log; DROP FUNCTION fail_audit();")
        .await
        .expect("remove the planted trigger");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_log_reads_leave_one_metadata_only_audit_row_and_never_the_log_content() {
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    // Three allowed callers, an explicit tail and the default: one row per read.
    let reads = [
        (Who::ClusterAdmin, "?tail=25", 25),
        (Who::Owner, "", 1000),
        (Who::Admin, "?tail=0", 0),
    ];
    for (n, (who, query, tail)) in reads.iter().enumerate() {
        let path = format!("{CONTAINER_LOGS}{query}");
        let response = call(&built, Some(*who), "GET", &path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{who:?}: {}",
            response.text()
        );
        // The caller really got the secret (the log is not hidden from an allowed reader) ...
        assert_eq!(
            response.json()["output"],
            fake_agent::SECRET_LOG_LINE,
            "{who:?}"
        );
        // ... and the row of this read is there, written before the answer.
        let rows = audit_metadata(&built, "ContainerLogsRead").await;
        assert_eq!(rows.len(), n + 1, "{who:?}: one row per read");
        assert_eq!(
            rows.last().unwrap(),
            &serde_json::json!({ "container_id": "c0ffee0123", "tail": tail }),
            "{who:?}: exactly the container id and the tail"
        );
    }
    // The row is the Server shape of every other audit_server_write row, under the cluster
    // that owns the server.
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'ContainerLogsRead' \
             AND resource_type = 'Server' AND resource_id = '{server_id}' AND cluster_id = '{cluster_id}'"
        )
        .await,
        "3"
    );
    // The secret of the log line is in NO column of NO audit row (planted failure: put the
    // output in the metadata and this fails).
    let everything = scalar(&built, ALL_AUDIT_TEXT).await;
    for canary in ["hunter2", "CANARY217", "sk_live", "password"] {
        assert!(
            !everything.contains(canary),
            "{canary} reached the audit log: {everything}"
        );
    }
}

#[test]
fn the_container_id_of_an_audit_row_is_capped_at_128_characters() {
    // A direct check of the helper: the route validates the id (<= 128), the cap is the second
    // line of defence for the row.
    use super::audit_container_id;
    assert_eq!(audit_container_id(&"a".repeat(300)).len(), 128);
    assert_eq!(audit_container_id("c0ffee0123"), "c0ffee0123");
    assert_eq!(audit_container_id(&"é".repeat(200)).chars().count(), 128);
    assert_eq!(audit_container_id(&"b".repeat(128)), "b".repeat(128));
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_actions_write_no_audit_row_for_a_denied_caller_or_an_agent_that_failed() {
    // Denied callers: no row for a refused log read, control, prune, or tunnel upgrade.
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    for (who, _) in LOGS_DENIED {
        let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?}");
    }
    let response = call(&built, None, "GET", CONTAINER_LOGS, None).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    for (who, _) in CONTROL_DENIED {
        for path in [CONTAINER_RESTART, PRUNE] {
            let response = call(&built, Some(who), "POST", path, None).await;
            assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?} {path}");
        }
    }
    // A Manager is refused the tunnels at the upgrade (Admin is the minimum).
    let addr = built.socket().await.addr();
    for path in [VNC, CONTAINER_EXEC] {
        let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Manager)).await;
        assert!(matches!(outcome, WsOutcome::Refused(_)), "{path}");
    }
    // A bad id is a 400 for an Admin and writes nothing either.
    let bad =
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged/logs";
    let response = call(&built, Some(Who::Owner), "GET", bad, None).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "0");

    // An agent that answers success=false (a 200 with `success: false`): nothing was done,
    // nothing is recorded, for the log read, the control and the prune alike.
    let (failing, _dirs2) = agent_app(AgentScript::Failing).await;
    for (method, path) in [
        ("GET", CONTAINER_LOGS),
        ("POST", CONTAINER_RESTART),
        ("POST", PRUNE),
    ] {
        let response = call(&failing, Some(Who::Owner), method, path, None).await;
        assert_eq!(response.status, StatusCode::OK, "{path}");
        assert_eq!(response.json()["success"], false, "{path}");
    }
    assert_eq!(scalar(&failing, CONTAINER_AUDIT_ROWS).await, "0");
    // The same calls against the answering agent DO write (the zero above is not a dead test).
    let (obliging, _dirs3) = agent_app(AgentScript::Obliging).await;
    for (method, path) in [
        ("GET", CONTAINER_LOGS),
        ("POST", CONTAINER_RESTART),
        ("POST", PRUNE),
    ] {
        let response = call(&obliging, Some(Who::Owner), method, path, None).await;
        assert_eq!(response.status, StatusCode::OK, "{path}");
    }
    assert_eq!(scalar(&obliging, CONTAINER_AUDIT_ROWS).await, "3");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_control_and_prune_leave_one_metadata_only_audit_row_each() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    for (action, row) in [
        ("start", "ContainerStart"),
        ("stop", "ContainerStop"),
        ("restart", "ContainerRestart"),
    ] {
        let path = format!(
            "/api/clusters/{{cluster_id}}/servers/{{server_id}}/docker/containers/c0ffee0123/{action}"
        );
        // The lowest role allowed (Manager) is audited like the others.
        let response = call(&built, Some(Who::Manager), "POST", &path, None).await;
        assert_eq!(response.status, StatusCode::OK, "{action}");
        assert_eq!(
            audit_metadata(&built, row).await,
            vec![serde_json::json!({ "container_id": "c0ffee0123" })],
            "{action}"
        );
    }
    let response = call(&built, Some(Who::Manager), "POST", PRUNE, None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        audit_metadata(&built, "DockerImagesPrune").await,
        vec![serde_json::json!({})]
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE (action LIKE 'Container%' OR action = 'DockerImagesPrune') \
             AND resource_type = 'Server' AND resource_id = '{server_id}' AND cluster_id = '{cluster_id}'"
        )
        .await,
        "4"
    );
    // An invalid action word is a 400 and writes nothing.
    let bad = "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/explode";
    let response = call(&built, Some(Who::Manager), "POST", bad, None).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "4");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_write_never_fails_the_container_log_read_control_or_prune() {
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    plant_failing_audit_table(&built).await;
    for (method, path) in [
        ("GET", CONTAINER_LOGS),
        ("POST", CONTAINER_RESTART),
        ("POST", PRUNE),
    ] {
        let response = call(&built, Some(Who::Owner), method, path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: the audit failure failed the call: {}",
            response.text()
        );
        assert_eq!(response.json()["success"], true, "{path}");
        assert_eq!(
            response.json()["output"],
            fake_agent::SECRET_LOG_LINE,
            "{path}"
        );
    }
    // The inserts really failed: nothing was recorded while the table was broken.
    repair_audit_table(&built).await;
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "0");
    // Repaired, the same read writes its row again.
    let response = call(&built, Some(Who::Owner), "GET", CONTAINER_LOGS, None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "1");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn vnc_and_docker_exec_sessions_leave_an_open_and_a_close_row_without_what_is_typed() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    // VNC
    let (mut vnc, _) = open_tunnel(&built, Who::Owner, VNC, 3).await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'VncOpen'",
        "1",
    )
    .await;
    vnc.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'VncClose'",
        "1",
    )
    .await;
    assert_eq!(
        audit_metadata(&built, "VncOpen").await,
        vec![serde_json::json!({})]
    );
    // Docker exec: the container id is the only metadata; a typed secret never reaches a row.
    let (mut exec, _) = open_tunnel(&built, Who::Owner, CONTAINER_EXEC, 16).await;
    exec.send_binary(b"echo hunter2-CANARY217\n").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'DockerExecOpen'",
        "1",
    )
    .await;
    exec.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action = 'DockerExecClose'",
        "1",
    )
    .await;
    for action in ["DockerExecOpen", "DockerExecClose"] {
        assert_eq!(
            audit_metadata(&built, action).await,
            vec![serde_json::json!({ "container_id": "c0ffee0123" })],
            "{action}"
        );
    }
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action IN ('VncOpen', 'VncClose', 'DockerExecOpen', 'DockerExecClose') \
             AND resource_type = 'Server' AND resource_id = '{server_id}' AND cluster_id = '{cluster_id}'"
        )
        .await,
        "4"
    );
    let everything = scalar(&built, ALL_AUDIT_TEXT).await;
    assert!(!everything.contains("CANARY217"), "{everything}");
}

/// One WRITE route of the directory-integrity and web-forensic features
/// (VEZHA-104) with what the agent must receive and what the audit row says.
struct IntegrityWrite {
    method: &'static str,
    path: &'static str,
    body: Option<&'static str>,
    command_type: i32,
    /// The parameters the backend builds, as JSON.
    params: &'static str,
    /// The `audit_log.action` of an allowed, successful call and its metadata.
    action: &'static str,
    /// The routes that can blind the monitoring (watch update and delete, baseline reset) need
    /// Admin or Owner (`verify_server_integrity_admin_access`, 0x000B000E: VEZHA-211); the other
    /// six stay at Manager (`verify_server_forensics_write_access`, 0x000B000B).
    admin_only: bool,
    audit: &'static str,
}

const WATCH_JSON: &str =
    r#"{"path":"/etc/nginx","name":"nginx","includes":["**/*.conf"],"excludes":["*.bak"]}"#;

/// The nine write routes. The ids in the paths are literals the backend accepts.
const INTEGRITY_WRITES: [IntegrityWrite; 9] = [
    IntegrityWrite {
        method: "POST",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report",
        body: Some(r#"{"days":14}"#),
        command_type: 20,
        params: r#"{"days":"14"}"#,
        action: "ForensicReportStart",
        admin_only: false,
        audit: r#"{"days":14}"#,
    },
    IntegrityWrite {
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/report-1",
        body: None,
        command_type: 23,
        params: r#"{"report_id":"report-1"}"#,
        action: "ForensicReportDelete",
        admin_only: false,
        audit: r#"{"report_id":"report-1"}"#,
    },
    IntegrityWrite {
        method: "POST",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        body: Some(WATCH_JSON),
        command_type: 25,
        params: r#"{"path":"/etc/nginx","name":"nginx","includes":"**/*.conf","excludes":"*.bak"}"#,
        action: "IntegrityWatchCreate",
        admin_only: false,
        audit: r#"{"path":"/etc/nginx"}"#,
    },
    IntegrityWrite {
        method: "PUT",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1",
        body: Some(WATCH_JSON),
        command_type: 25,
        params: r#"{"watch_id":"watch-1","path":"/etc/nginx","name":"nginx","includes":"**/*.conf","excludes":"*.bak"}"#,
        action: "IntegrityWatchUpdate",
        admin_only: true,
        audit: r#"{"watch_id":"watch-1","path":"/etc/nginx"}"#,
    },
    IntegrityWrite {
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1",
        body: None,
        command_type: 26,
        params: r#"{"watch_id":"watch-1"}"#,
        action: "IntegrityWatchDelete",
        admin_only: true,
        audit: r#"{"watch_id":"watch-1"}"#,
    },
    IntegrityWrite {
        method: "POST",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/reset-baseline",
        body: None,
        command_type: 27,
        params: r#"{"watch_id":"watch-1"}"#,
        action: "IntegrityBaselineReset",
        admin_only: true,
        audit: r#"{"watch_id":"watch-1"}"#,
    },
    IntegrityWrite {
        method: "POST",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/snapshots/run-now",
        body: None,
        command_type: 33,
        params: r#"{"watch_id":"watch-1"}"#,
        action: "IntegritySnapshotRun",
        admin_only: false,
        audit: r#"{"watch_id":"watch-1"}"#,
    },
    IntegrityWrite {
        method: "POST",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff",
        body: Some(r#"{"fromTs":"baseline","toTs":"20260422T040000Z"}"#),
        command_type: 29,
        params: r#"{"watch_id":"watch-1","from_ts":"baseline","to_ts":"20260422T040000Z"}"#,
        action: "IntegrityDiffStart",
        admin_only: false,
        audit: r#"{"watch_id":"watch-1","from_ts":"baseline","to_ts":"20260422T040000Z"}"#,
    },
    IntegrityWrite {
        method: "DELETE",
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff/report-1",
        body: None,
        command_type: 32,
        params: r#"{"report_id":"report-1"}"#,
        action: "IntegrityDiffDelete",
        admin_only: false,
        audit: r#"{"report_id":"report-1"}"#,
    },
];

/// The callers that keep the six Manager-level routes: a cluster Manager (the lowest role
/// allowed), a cluster Admin, the owner and a platform admin. (The read routes use it too.)
const INTEGRITY_ALLOWED: [Who; 4] = [Who::Manager, Who::ClusterAdmin, Who::Owner, Who::Admin];

/// The same without the Manager: the three Admin-level routes (VEZHA-211).
const INTEGRITY_ADMIN_ALLOWED: [Who; 3] = [Who::ClusterAdmin, Who::Owner, Who::Admin];

/// The callers a write route keeps.
fn integrity_allowed(route: &IntegrityWrite) -> &'static [Who] {
    if route.admin_only {
        &INTEGRITY_ADMIN_ALLOWED
    } else {
        &INTEGRITY_ALLOWED
    }
}

/// The 403 a caller of too low a role gets from the write route.
fn integrity_role_code(route: &IntegrityWrite) -> &'static str {
    if route.admin_only {
        "0x000B000E"
    } else {
        "0x000B000B"
    }
}

fn integrity_role_text(route: &IntegrityWrite) -> &'static str {
    if route.admin_only {
        INTEGRITY_ADMIN_TEXT
    } else {
        INTEGRITY_VIEWER_TEXT
    }
}

/// Every caller refused on a write route, with the answer: the role gate (a Viewer, and on the
/// Admin-level routes a Manager too), the membership check (an outsider) and the account checks
/// (blocked, deleted).
fn integrity_denied(route: &IntegrityWrite) -> Vec<(Who, &'static str)> {
    let mut denied = vec![(Who::Viewer, integrity_role_code(route))];
    if route.admin_only {
        denied.push((Who::Manager, "0x000B000E"));
    }
    denied.extend([
        (Who::Outsider, "0x00030022"),
        (Who::Blocked, "0x00010017"),
        (Who::Deleted, "0x00010016"),
    ]);
    denied
}

/// The licence refusal of the integrity routes and the one of the forensic routes (VEZHA-129):
/// the same code, 0x000D0032, a text for each feature.
const INTEGRITY_LICENSE_TEXT: &str = "Directory integrity monitoring requires the Total license";
const FORENSICS_LICENSE_TEXT: &str = "Web log forensics requires the Total license";

/// The routes under `/integrity/` use the integrity licence gate (a platform admin is exempt);
/// the `web-stats/forensic-report` ones keep the forensics gate.
fn is_integrity_route(path: &str) -> bool {
    path.contains("/integrity/")
}

fn licence_text_of(path: &str) -> &'static str {
    if is_integrity_route(path) {
        INTEGRITY_LICENSE_TEXT
    } else {
        FORENSICS_LICENSE_TEXT
    }
}

const INTEGRITY_ADMIN_TEXT: &str =
    "Admin or Owner role required to change or delete integrity watches or reset the baseline";

fn json_of(text: &str) -> serde_json::Value {
    serde_json::from_str(text).expect("a JSON constant")
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_reach_the_agent_for_a_manager_an_admin_the_owner_and_a_platform_admin()
 {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    for route in &INTEGRITY_WRITES {
        for &who in integrity_allowed(route) {
            let mark = agent.mark();
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {} {}: {}",
                route.method,
                route.path,
                response.text()
            );
            assert_eq!(
                response.json(),
                serde_json::json!({"stub": true, "commandType": route.command_type}),
                "{who:?} {}",
                route.path
            );
            let sent = sent_since(agent, mark);
            let [
                Received::Command {
                    command_type,
                    params,
                    ..
                },
            ] = sent.as_slice()
            else {
                panic!(
                    "{who:?} {}: expected exactly one command, got {sent:?}",
                    route.path
                );
            };
            assert_eq!(*command_type, route.command_type, "{who:?} {}", route.path);
            assert_eq!(
                serde_json::to_value(params).unwrap(),
                json_of(route.params),
                "{who:?} {}",
                route.path
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_are_relayed_for_a_manager_to_an_agent_on_another_node() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    for route in &INTEGRITY_WRITES {
        for &who in integrity_allowed(route) {
            let before = nats.published_on("vezha.cmd.").len();
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
            let relayed = nats.published_on("vezha.cmd.");
            assert_eq!(relayed.len(), before + 1, "{who:?} {}", route.path);
            assert_eq!(
                relayed.last().unwrap().json(),
                serde_json::json!({
                    "command_type": route.command_type,
                    "params": json_of(route.params)
                }),
                "{who:?} {}",
                route.path
            );
        }
    }
}

const INTEGRITY_VIEWER_TEXT: &str = "Manager, Admin or Owner role required to change integrity watches or run forensic scans on a server";

/// Requests a Viewer gets refused for BEFORE the id, the body or the licence is
/// looked at (an invalid watch id, an empty path, a malformed stamp, a report id
/// that is a path), with the role code of the route (VEZHA-211: the watch update, delete and
/// baseline reset have their own) and whether a Manager is refused there too.
const INTEGRITY_MALFORMED: [(&str, &str, Option<&str>, &str); 6] = [
    (
        "PUT",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b",
        Some(WATCH_JSON),
        "0x000B000E",
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        Some(r#"{"path":""}"#),
        "0x000B000B",
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff",
        Some(r#"{"fromTs":"2026-04-22","toTs":"baseline"}"#),
        "0x000B000B",
    ),
    (
        "DELETE",
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/..%2Fetc%2Fpasswd",
        None,
        "0x000B000B",
    ),
    (
        "DELETE",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b",
        None,
        "0x000B000E",
    ),
    (
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b/reset-baseline",
        None,
        "0x000B000E",
    ),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_refuse_a_viewer_and_send_the_agent_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    for route in &INTEGRITY_WRITES {
        for (who, code) in integrity_denied(route) {
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {} {}: {}",
                route.method,
                route.path,
                response.text()
            );
        }
        // the answer for a Viewer names the integrity and forensic features (on the three
        // Admin-level routes the Manager gets the same text as the Viewer: VEZHA-211)
        let refused_roles: &[Who] = if route.admin_only {
            &[Who::Viewer, Who::Manager]
        } else {
            &[Who::Viewer]
        };
        for &who in refused_roles {
            let refused = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                refused.json()["error"],
                integrity_role_text(route),
                "{who:?} {}",
                route.path
            );
        }
        // no token at all is still the sign-in answer
        let anonymous = call(&built, None, route.method, route.path, route.body).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{}", route.path);
    }
    // the role is decided before the request is looked at
    for (method, path, body, code) in INTEGRITY_MALFORMED {
        let response = call(&built, Some(Who::Viewer), method, path, body).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some(code)),
            "{method} {path}: {}",
            response.text()
        );
        // a Manager is refused on the Admin-level ones before the id is looked at too, and
        // passes the role on the others (a malformed id or body is then the 400 it always was)
        let manager = call(&built, Some(Who::Manager), method, path, body).await;
        if code == "0x000B000E" {
            assert_eq!(
                (manager.status, code_of(&manager).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "Manager {method} {path}: {}",
                manager.text()
            );
        } else {
            assert_ne!(
                code_of(&manager).as_deref(),
                Some("0x000B000B"),
                "Manager {method} {path}"
            );
        }
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
    // Order against the licence check (server db-01 has no Total licence): a
    // Viewer is refused for its ROLE first, and so is a Manager on the three Admin-level
    // routes; a Manager elsewhere and a cluster Admin or Owner, who pass the role, get the
    // licence refusal, with the text of THEIR feature (VEZHA-129: the integrity routes say
    // `Directory integrity monitoring ...`, the forensic ones keep `Web log forensics ...`). A
    // platform admin gets the licence refusal on the two forensic routes (not exempt there) and
    // passes the integrity licence gate on the seven integrity ones (db-01 has no agent, so it
    // meets the 502 of a server without one; the accepted write with its audit row is pinned by
    // the snapshots of the alerts suite, and VEZHA-104 / VEZHA-211 rows are unchanged).
    for route in &INTEGRITY_WRITES {
        let path = route.path.replace("{server_id}", "{db_server_id}");
        let integrity = is_integrity_route(route.path);
        let manager_code = if route.admin_only {
            "0x000B000E"
        } else {
            "0x000D0032"
        };
        let mut refused = vec![
            (Who::Viewer, integrity_role_code(route)),
            (Who::Manager, manager_code),
            (Who::ClusterAdmin, "0x000D0032"),
            (Who::Owner, "0x000D0032"),
        ];
        if !integrity {
            refused.push((Who::Admin, "0x000D0032"));
        }
        refused.push((Who::Outsider, "0x00030022"));
        for (who, code) in refused {
            let response = call(&built, Some(who), route.method, &path, route.body).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
            if code == "0x000D0032" {
                assert_eq!(
                    response.json()["error"],
                    licence_text_of(route.path),
                    "{who:?} {path}"
                );
            }
        }
        if integrity {
            let audit = format!(
                "SELECT count(*)::text FROM audit_log WHERE action = '{}' \
                 AND actor_id = '{{platform_admin_user_id}}'",
                route.action
            );
            let rows_before = scalar(&built, &audit).await;
            let response = call(&built, Some(Who::Admin), route.method, &path, route.body).await;
            // db-01 has no agent connected: past the licence gate the platform admin meets the
            // 502 of a server without an agent (0x000D0011), not the 403 0x000D0032; that answer
            // sends nothing and is not audited
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_GATEWAY, Some("0x000D0011")),
                "platform admin {path}: {}",
                response.text()
            );
            assert_eq!(
                scalar(&built, &audit).await,
                rows_before,
                "platform admin {path}: a write that reached no agent leaves no {} row",
                route.action
            );
        }
        // a server of another cluster: the Viewer is no member there
        let other = route
            .path
            .replace("{server_id}", "{other_server_id}")
            .replace("{cluster_id}", "{other_cluster_id}");
        let response = call(&built, Some(Who::Viewer), route.method, &other, route.body).await;
        assert_eq!(
            code_of(&response).as_deref(),
            Some("0x00030022"),
            "{other}: {}",
            response.text()
        );
        // an unknown server stays a 404 for a Viewer too
        let unknown = route
            .path
            .replace("{server_id}", "11111111-1111-1111-1111-111111111111");
        let response = call(
            &built,
            Some(Who::Viewer),
            route.method,
            &unknown,
            route.body,
        )
        .await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{unknown}");
    }
    assert!(sent_since(agent, mark).is_empty());
    // the read routes of the same features are refused to a Viewer too, with their own code
    // (VEZHA-216; the dedicated tests below)
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_refuse_a_viewer_before_anything_is_published_to_an_agent_on_another_node()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let relayed = || nats.published_on("vezha.cmd.").len();
    let before = relayed();
    for route in &INTEGRITY_WRITES {
        for (who, code) in integrity_denied(route) {
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
        }
        let path = route.path.replace("{server_id}", "{db_server_id}");
        let response = call(&built, Some(Who::Viewer), route.method, &path, route.body).await;
        assert_eq!(
            code_of(&response).as_deref(),
            Some(integrity_role_code(route)),
            "{path}"
        );
    }
    for (method, path, body, code) in INTEGRITY_MALFORMED {
        let response = call(&built, Some(Who::Viewer), method, path, body).await;
        assert_eq!(code_of(&response).as_deref(), Some(code), "{path}");
    }
    assert_eq!(relayed(), before, "a refused call was relayed");
    // and the lowest allowed role is relayed once per call: a Manager on the create route, an
    // Admin on the three Admin-level ones
    let route = &INTEGRITY_WRITES[2];
    let response = call(
        &built,
        Some(Who::Manager),
        route.method,
        route.path,
        route.body,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(relayed(), before + 1);
    for (done, route) in INTEGRITY_WRITES
        .iter()
        .filter(|route| route.admin_only)
        .enumerate()
    {
        let response = call(
            &built,
            Some(Who::ClusterAdmin),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        assert_eq!(relayed(), before + 2 + done, "{}", route.path);
    }
}

/// The decision of VEZHA-211 in one place (a documented default the owner may change): a Manager
/// is refused on the three operations that can blind the monitoring, with the code and text of the
/// Admin-level gate, and the agent is sent nothing; the same Manager keeps the other six writes;
/// an Admin, the Owner and a platform admin keep all nine.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_cannot_update_or_delete_a_watch_or_reset_a_baseline_but_keeps_the_other_six_writes()
 {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let blinding: Vec<&IntegrityWrite> = INTEGRITY_WRITES
        .iter()
        .filter(|route| route.admin_only)
        .collect();
    assert_eq!(
        blinding.iter().map(|r| r.action).collect::<Vec<_>>(),
        [
            "IntegrityWatchUpdate",
            "IntegrityWatchDelete",
            "IntegrityBaselineReset"
        ]
    );
    for route in &INTEGRITY_WRITES {
        let mark = agent.mark();
        let response = call(
            &built,
            Some(Who::Manager),
            route.method,
            route.path,
            route.body,
        )
        .await;
        let sent = sent_since(agent, mark);
        if route.admin_only {
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some("0x000B000E")),
                "{} {}: {}",
                route.method,
                route.path,
                response.text()
            );
            assert_eq!(response.json()["error"], INTEGRITY_ADMIN_TEXT);
            assert!(sent.is_empty(), "{}: the agent got {sent:?}", route.path);
        } else {
            assert_eq!(response.status, StatusCode::OK, "{}", response.text());
            assert_eq!(sent.len(), 1, "{}: {sent:?}", route.path);
        }
    }
    // no audit row for the three refused calls, one for each of the six kept ones
    for route in &INTEGRITY_WRITES {
        let rows = scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log WHERE action = '{}' \
                 AND actor_id = '{{manager_user_id}}'",
                route.action
            ),
        )
        .await;
        assert_eq!(
            rows,
            if route.admin_only { "0" } else { "1" },
            "{}",
            route.action
        );
    }
    // Admin, Owner and a platform admin keep all nine
    for route in &INTEGRITY_WRITES {
        for who in [Who::ClusterAdmin, Who::Owner, Who::Admin] {
            let mark = agent.mark();
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
            assert_eq!(sent_since(agent, mark).len(), 1, "{who:?} {}", route.path);
        }
    }
}

/// The Total gate of the forensics and integrity routes through HTTP (VEZHA-162): the licence is
/// judged by the loader and resolver the agent handshake uses, so the answer flips in both
/// directions against what the gate's own copy of the rules said before. A PAUSED Total, and a
/// Total that activates in the future, no longer open the routes (200 became 403); an old Total
/// beside a newer 360 does (403 became 200: the newest row no longer wins whatever its level); a
/// 360 alone still does not. A refused call reaches no agent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_total_gate_of_the_forensics_routes_follows_the_licence_the_handshake_resolves() {
    async fn gate(built: &Built, label: &str, passes: bool) {
        let agent = built.agent.as_ref().unwrap();
        for (method, path, body) in [
            (
                INTEGRITY_WRITES[2].method,
                INTEGRITY_WRITES[2].path,
                INTEGRITY_WRITES[2].body,
            ),
            ("GET", INTEGRITY_READS[0].path, None),
        ] {
            let mark = agent.mark();
            let response = call(built, Some(Who::Owner), method, path, body).await;
            let sent = sent_since(agent, mark);
            if passes {
                assert_eq!(
                    response.status,
                    StatusCode::OK,
                    "{label}: {method} {path}: {}",
                    response.text()
                );
                assert_eq!(sent.len(), 1, "{label}: {method} {path}: {sent:?}");
            } else {
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::FORBIDDEN, Some("0x000D0032")),
                    "{label}: {method} {path}: {}",
                    response.text()
                );
                assert!(sent.is_empty(), "{label}: {method} {path}: {sent:?}");
            }
        }
    }

    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let fixture = built.fixture.as_ref().unwrap();
    let server = fixture.id("server_id");
    let total = fixture.id("license_id");
    let spare_360 = fixture.id("spare_license_id");
    let assignment = fixture.id("assignment_id");

    gate(&built, "a valid Total", true).await;

    // 200 -> 403: a Total an admin paused
    run_sql(
        &built,
        "pause",
        &format!("UPDATE licenses SET paused_at = NOW() WHERE id = '{total}'"),
    )
    .await;
    gate(&built, "a paused Total", false).await;
    run_sql(
        &built,
        "unpause",
        &format!("UPDATE licenses SET paused_at = NULL WHERE id = '{total}'"),
    )
    .await;
    gate(&built, "the Total unpaused", true).await;

    // 200 -> 403: a Total whose assignment activates in the future
    run_sql(
        &built,
        "activates later",
        &format!(
            "UPDATE server_license_assignments SET activates_at = CURRENT_DATE + 5 \
             WHERE id = '{assignment}'"
        ),
    )
    .await;
    gate(&built, "a Total that activates in 5 days", false).await;
    run_sql(
        &built,
        "activates again",
        &format!(
            "UPDATE server_license_assignments SET activates_at = DATE '2020-01-01' \
             WHERE id = '{assignment}'"
        ),
    )
    .await;
    gate(&built, "the Total active again", true).await;

    // 403 -> 200: the old Total beside a NEWER 360 (the newest row won before: 360)
    run_sql(
        &built,
        "newer 360",
        &format!(
            "INSERT INTO server_license_assignments (id, server_id, license_id, activates_at) \
             VALUES (gen_random_uuid(), '{server}', '{spare_360}', DATE '2021-01-01')"
        ),
    )
    .await;
    gate(&built, "an old Total and a newer 360", true).await;

    // and a 360 alone is still not Total
    run_sql(
        &built,
        "total deactivated",
        &format!(
            "UPDATE server_license_assignments SET deactivated_at = NOW() \
             WHERE id = '{assignment}'"
        ),
    )
    .await;
    gate(&built, "a 360 alone", false).await;
}

/// One READ route of the directory-integrity and web-forensic features (VEZHA-216) with the
/// command and parameters the agent must receive. Every one needs the Manager role or higher.
struct IntegrityRead {
    path: &'static str,
    command_type: i32,
    /// The parameters the backend builds, as JSON.
    params: &'static str,
}

/// The seven read routes: forensic status (21) and fetch (22), watch list (34) and get (24),
/// snapshot list (28), diff status (30) and fetch (31).
const INTEGRITY_READS: [IntegrityRead; 7] = [
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/report-1",
        command_type: 21,
        params: r#"{"report_id":"report-1"}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/report-1/chunk?offset=10&maxBytes=4096",
        command_type: 22,
        params: r#"{"report_id":"report-1","offset":"10","max_bytes":"4096"}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        command_type: 34,
        params: r#"{}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1",
        command_type: 24,
        params: r#"{"watch_id":"watch-1"}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/snapshots",
        command_type: 28,
        params: r#"{"watch_id":"watch-1"}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff/report-1",
        command_type: 30,
        params: r#"{"report_id":"report-1"}"#,
    },
    IntegrityRead {
        path: "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff/report-1/chunk?offset=10&maxBytes=4096",
        command_type: 31,
        params: r#"{"report_id":"report-1","offset":"10","max_bytes":"4096"}"#,
    },
];

/// Every caller refused on the seven read routes: the role gate of VEZHA-216 (a Viewer,
/// 0x000B000D, a code of its own: the text of 0x000B000B talks about changing watches and
/// running scans), the membership check (an outsider) and the account checks (blocked,
/// deleted), which stay as they were.
const INTEGRITY_READ_DENIED: [(Who, &str); 4] = [
    (Who::Viewer, "0x000B000D"),
    (Who::Outsider, "0x00030022"),
    (Who::Blocked, "0x00010017"),
    (Who::Deleted, "0x00010016"),
];

const INTEGRITY_READ_VIEWER_TEXT: &str = "Manager, Admin or Owner role required to read integrity watches, snapshots, diffs and forensic reports on a server";

/// Requests a Viewer is refused for BEFORE the id is looked at (a watch id with a space, a
/// report id that is a path, one that is too long).
const INTEGRITY_READ_MALFORMED: [&str; 4] = [
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b",
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/a%20b/snapshots",
    "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/..%2Fetc%2Fpasswd",
    "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/watch-1/diff/..%2Fetc%2Fpasswd/chunk",
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_reach_the_agent_for_a_manager_an_admin_the_owner_and_a_platform_admin()
 {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    for route in &INTEGRITY_READS {
        for who in INTEGRITY_ALLOWED {
            let mark = agent.mark();
            let response = call(&built, Some(who), "GET", route.path, None).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
            assert_eq!(
                response.json(),
                serde_json::json!({"stub": true, "commandType": route.command_type}),
                "{who:?} {}",
                route.path
            );
            let sent = sent_since(agent, mark);
            let [
                Received::Command {
                    command_type,
                    params,
                    ..
                },
            ] = sent.as_slice()
            else {
                panic!(
                    "{who:?} {}: expected exactly one command, got {sent:?}",
                    route.path
                );
            };
            assert_eq!(*command_type, route.command_type, "{who:?} {}", route.path);
            assert_eq!(
                serde_json::to_value(params).unwrap(),
                json_of(route.params),
                "{who:?} {}",
                route.path
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_are_relayed_for_a_manager_to_an_agent_on_another_node() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    for route in &INTEGRITY_READS {
        for who in INTEGRITY_ALLOWED {
            let before = nats.published_on("vezha.cmd.").len();
            let response = call(&built, Some(who), "GET", route.path, None).await;
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
            let relayed = nats.published_on("vezha.cmd.");
            assert_eq!(relayed.len(), before + 1, "{who:?} {}", route.path);
            assert_eq!(
                relayed.last().unwrap().json(),
                serde_json::json!({
                    "command_type": route.command_type,
                    "params": json_of(route.params)
                }),
                "{who:?} {}",
                route.path
            );
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_refuse_a_viewer_and_send_the_agent_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    for route in &INTEGRITY_READS {
        for (who, code) in INTEGRITY_READ_DENIED {
            let response = call(&built, Some(who), "GET", route.path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
        }
        // the answer for a Viewer names the READ of the integrity and forensic features, not
        // the text of the write gate
        let viewer = call(&built, Some(Who::Viewer), "GET", route.path, None).await;
        assert_eq!(
            viewer.json()["error"],
            INTEGRITY_READ_VIEWER_TEXT,
            "{}",
            route.path
        );
        // no token at all is still the sign-in answer
        let anonymous = call(&built, None, "GET", route.path, None).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{}", route.path);
    }
    // the role is decided before the id is looked at
    for path in INTEGRITY_READ_MALFORMED {
        let response = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000B000D")),
            "{path}: {}",
            response.text()
        );
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
    // Order against the licence check (server db-01 has no Total licence): a Viewer is
    // refused for its ROLE first; a Manager, who passes the role, still gets the licence
    // refusal, with the text of its feature (VEZHA-129: `Directory integrity monitoring ...` on
    // the integrity reads, `Web log forensics ...` on the forensic ones). A platform admin gets
    // the same refusal on the two forensic reads (not exempt there) and passes the integrity
    // licence gate on the five integrity reads (db-01 has no agent, so it meets the 502 of a
    // server without one: past the licence, nothing sent).
    for route in &INTEGRITY_READS {
        let path = route.path.replace("{server_id}", "{db_server_id}");
        let integrity = is_integrity_route(route.path);
        let mut refused = vec![(Who::Viewer, "0x000B000D"), (Who::Manager, "0x000D0032")];
        if !integrity {
            refused.push((Who::Admin, "0x000D0032"));
        }
        refused.push((Who::Outsider, "0x00030022"));
        for (who, code) in refused {
            let response = call(&built, Some(who), "GET", &path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
            if code == "0x000D0032" {
                assert_eq!(
                    response.json()["error"],
                    licence_text_of(route.path),
                    "{who:?} {path}"
                );
            }
        }
        if integrity {
            // db-01 has no agent connected: past the licence gate the platform admin meets the
            // 502 of a server without an agent (0x000D0011), not the 403 0x000D0032
            let response = call(&built, Some(Who::Admin), "GET", &path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_GATEWAY, Some("0x000D0011")),
                "platform admin {path}: {}",
                response.text()
            );
        }
        // a server of another cluster: the Viewer is no member there
        let other = route
            .path
            .replace("{server_id}", "{other_server_id}")
            .replace("{cluster_id}", "{other_cluster_id}");
        let response = call(&built, Some(Who::Viewer), "GET", &other, None).await;
        assert_eq!(
            code_of(&response).as_deref(),
            Some("0x00030022"),
            "{other}: {}",
            response.text()
        );
        // an unknown server stays a 404 for a Viewer too
        let unknown = route
            .path
            .replace("{server_id}", "11111111-1111-1111-1111-111111111111");
        let response = call(&built, Some(Who::Viewer), "GET", &unknown, None).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{unknown}");
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

/// VEZHA-129 QA: the integrity licence exemption belongs to the platform admin of THIS request
/// (`auth.is_admin`, the verified token claim) and to nobody else, and it sits behind the sign-in
/// and the account standing. On server db-01 (no Total licence) over all twelve integrity routes:
/// (1) a cluster Owner whose STORED `is_admin` flag is set but whose token carries no verified
/// admin claim (a token with no `realm_access`, or one with plain roles) is NOT exempt and gets
/// the integrity licence refusal; (2) a BLOCKED or DELETED platform admin with a valid admin
/// token is refused for the account, never reaching the licence gate; (3) a refused call sends
/// the agent nothing and leaves no audit row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_licence_exemption_needs_a_verified_admin_claim_and_an_account_in_good_standing()
{
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let fixture = built.fixture.as_ref().unwrap();
    let mut routes: Vec<(&str, String, Option<&str>)> = Vec::new();
    for route in INTEGRITY_WRITES
        .iter()
        .filter(|r| is_integrity_route(r.path))
    {
        routes.push((
            route.method,
            route.path.replace("{server_id}", "{db_server_id}"),
            route.body,
        ));
    }
    for route in INTEGRITY_READS
        .iter()
        .filter(|r| is_integrity_route(r.path))
    {
        routes.push((
            "GET",
            route.path.replace("{server_id}", "{db_server_id}"),
            None,
        ));
    }
    assert_eq!(routes.len(), 12, "the twelve integrity routes");
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "vezha129-qa")
        .await
        .expect("connect");
    let audit_before = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    let send = |token: String, method: &str, path: &str, body: Option<&str>| {
        let mut request = super::http_harness::TestRequest::new(method, &fixture.resolve(path))
            .client_ip(&next_client_ip())
            .bearer(&token);
        if let Some(body) = body {
            request = request.json_body(&fixture.resolve(body));
        }
        built.app.fetch(request)
    };

    // (1) the stored flag alone is nothing: the Owner of the cluster, flag set, two kinds of
    // token that carry no verified admin claim
    let owner = fixture.id("owner_user_id");
    client
        .execute(
            "UPDATE app_users SET is_admin = TRUE WHERE id = $1",
            &[&owner],
        )
        .await
        .expect("set the stored flag of the owner");
    let no_claim = token_spec(Who::Owner, Some(fixture)).no_realm_access();
    for (method, path, body) in &routes {
        let token = built.app.stub.mint(&no_claim);
        let response = send(token, method, path, *body).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000D0032")),
            "stored flag, no claim: {method} {path}: {}",
            response.text()
        );
        assert_eq!(
            response.json()["error"],
            INTEGRITY_LICENSE_TEXT,
            "{method} {path}"
        );
    }
    let still_stored = scalar(
        &built,
        &format!("SELECT is_admin::text FROM app_users WHERE id = '{owner}'"),
    )
    .await;
    assert_eq!(
        still_stored, "true",
        "no claim decides nothing, so the stored flag is not written"
    );
    // a token with plain roles is a DECISION (not an admin): refused all the same
    let plain = token_spec(Who::Owner, Some(fixture));
    for (method, path, body) in &routes {
        let token = built.app.stub.mint(&plain);
        let response = send(token, method, path, *body).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000D0032")),
            "stored flag, plain roles: {method} {path}: {}",
            response.text()
        );
    }

    // (2) a blocked platform admin with a valid admin token: the account answer, not the
    // licence one, on every route; then the same for a deleted one
    let admin = fixture.id("platform_admin_user_id");
    for (set, code) in [
        ("blocked_at = NOW()", "0x00010017"),
        ("blocked_at = NULL, deleted_at = NOW()", "0x00010016"),
    ] {
        client
            .execute(
                &format!("UPDATE app_users SET {set} WHERE id = $1"),
                &[&admin],
            )
            .await
            .expect("change the standing of the platform admin");
        for (method, path, body) in &routes {
            let token = built.app.stub.mint(&token_spec(Who::Admin, Some(fixture)));
            let response = send(token, method, path, *body).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{set}: {method} {path}: {}",
                response.text()
            );
        }
    }
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        audit_before,
        "a refused call left an audit row"
    );
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_refuse_a_viewer_before_anything_is_published_to_an_agent_on_another_node()
 {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let relayed = || nats.published_on("vezha.cmd.").len();
    let before = relayed();
    for route in &INTEGRITY_READS {
        for (who, code) in INTEGRITY_READ_DENIED {
            let response = call(&built, Some(who), "GET", route.path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {}: {}",
                route.path,
                response.text()
            );
        }
        let path = route.path.replace("{server_id}", "{db_server_id}");
        let response = call(&built, Some(Who::Viewer), "GET", &path, None).await;
        assert_eq!(code_of(&response).as_deref(), Some("0x000B000D"), "{path}");
    }
    for path in INTEGRITY_READ_MALFORMED {
        let response = call(&built, Some(Who::Viewer), "GET", path, None).await;
        assert_eq!(code_of(&response).as_deref(), Some("0x000B000D"), "{path}");
    }
    assert_eq!(relayed(), before, "a refused call was relayed");
    // and the lowest allowed role is relayed once per call
    let response = call(
        &built,
        Some(Who::Manager),
        "GET",
        INTEGRITY_READS[2].path,
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(relayed(), before + 1);
}

// ---- QA of VEZHA-216: role change, other clusters, unusable credentials, inference ----

/// Every read route as `who`: the status and the code of the answer (`None` for a 200).
async fn integrity_read_outcomes(built: &Built, who: Who) -> Vec<(u16, Option<String>)> {
    let mut out = Vec::new();
    for route in &INTEGRITY_READS {
        let response = call(built, Some(who), "GET", route.path, None).await;
        out.push((response.status.as_u16(), code_of(&response)));
    }
    out
}

/// The cached member role is no cache: a role change in `cluster_members` takes effect on the
/// NEXT request, in both directions, and a removed member is an outsider at once. Nothing is
/// sent to the agent for the requests that are refused.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_follow_a_role_change_on_the_next_request() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let fixture = built.fixture.as_ref().unwrap();
    let set_role = |role: &str| {
        fixture.resolve(&format!(
            "UPDATE cluster_members SET role = '{role}' WHERE user_id = '{{user_id}}' AND cluster_id = '{{cluster_id}}'"
        ))
    };
    let refused = |outcomes: &[(u16, Option<String>)], code: &str, step: &str| {
        for (index, (status, got)) in outcomes.iter().enumerate() {
            assert_eq!(
                (*status, got.as_deref()),
                (403, Some(code)),
                "{step}: route {index}"
            );
        }
    };
    let mark = agent.mark();
    // the Viewer fixture member: refused
    refused(
        &integrity_read_outcomes(&built, Who::Viewer).await,
        "0x000B000D",
        "as a Viewer",
    );
    assert!(sent_since(agent, mark).is_empty());
    // promoted to Manager: the very next request of the SAME token goes through
    run_sql(&built, "promote", &set_role("Manager")).await;
    let promoted = integrity_read_outcomes(&built, Who::Viewer).await;
    assert!(
        promoted
            .iter()
            .all(|(status, code)| *status == 200 && code.is_none()),
        "promoted to Manager: {promoted:?}"
    );
    assert_eq!(sent_since(agent, mark).len(), INTEGRITY_READS.len());
    // demoted again: refused again, nothing more sent
    run_sql(&built, "demote", &set_role("Viewer")).await;
    let before = sent_since(agent, mark).len();
    refused(
        &integrity_read_outcomes(&built, Who::Viewer).await,
        "0x000B000D",
        "demoted again",
    );
    assert_eq!(sent_since(agent, mark).len(), before);
    // an unknown role string never passes
    run_sql(&built, "odd role", &set_role("Superuser")).await;
    refused(
        &integrity_read_outcomes(&built, Who::Viewer).await,
        "0x000B000D",
        "an unknown role",
    );
    // a Manager demoted to Viewer is refused, a Viewer promoted to Admin is let in
    run_sql(
        &built,
        "demote the Manager",
        &fixture.resolve(
            "UPDATE cluster_members SET role = 'Viewer' WHERE user_id = '{manager_user_id}' AND cluster_id = '{cluster_id}'",
        ),
    )
    .await;
    refused(
        &integrity_read_outcomes(&built, Who::Manager).await,
        "0x000B000D",
        "a demoted Manager",
    );
    run_sql(&built, "admin", &set_role("Admin")).await;
    let admin = integrity_read_outcomes(&built, Who::Viewer).await;
    assert!(
        admin.iter().all(|(status, _)| *status == 200),
        "promoted to Admin: {admin:?}"
    );
    // removed from the cluster: an outsider at once, with the membership answer
    let before = sent_since(agent, mark).len();
    run_sql(
        &built,
        "remove",
        &fixture.resolve(
            "DELETE FROM cluster_members WHERE user_id = '{user_id}' AND cluster_id = '{cluster_id}'",
        ),
    )
    .await;
    refused(
        &integrity_read_outcomes(&built, Who::Viewer).await,
        "0x00030022",
        "removed from the cluster",
    );
    assert_eq!(sent_since(agent, mark).len(), before);
}

/// A role in ANOTHER cluster is worth nothing here: the gate takes the cluster from the server,
/// not from the path. A Manager of cluster-b is an outsider on web-01; a Viewer of cluster-a who is
/// Manager of cluster-b stays a Viewer on web-01 even when the path names cluster-b; the Manager
/// of cluster-a is an outsider on the server of cluster-b. Nothing reaches the agent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_give_a_role_in_another_cluster_no_weight() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "managers of cluster-b",
        &fixture.resolve(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
             ('{other_cluster_id}', '{outsider_user_id}', 'Manager'), \
             ('{other_cluster_id}', '{user_id}', 'Manager')",
        ),
    )
    .await;
    let mark = agent.mark();
    for route in &INTEGRITY_READS {
        // the outsider is Manager of cluster-b, and says so in the path
        for path in [
            route.path.to_string(),
            route.path.replace("{cluster_id}", "{other_cluster_id}"),
        ] {
            let response = call(&built, Some(Who::Outsider), "GET", &path, None).await;
            if path != route.path {
                // VEZHA-145: the path of another cluster is the answer of an unknown server
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::NOT_FOUND, Some("0x00030024")),
                    "{path}"
                );
                continue;
            }
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some("0x00030022")),
                "outsider (Manager of cluster-b) {path}: {}",
                response.text()
            );
        }
        // the Viewer of cluster-a is Manager of cluster-b: the path naming cluster-b changes nothing
        for path in [
            route.path.to_string(),
            route.path.replace("{cluster_id}", "{other_cluster_id}"),
        ] {
            let response = call(&built, Some(Who::Viewer), "GET", &path, None).await;
            if path != route.path {
                // VEZHA-145: the path of another cluster is the answer of an unknown server
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::NOT_FOUND, Some("0x00030024")),
                    "{path}"
                );
                continue;
            }
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some("0x000B000D")),
                "Viewer (Manager of cluster-b) {path}: {}",
                response.text()
            );
        }
        // the Manager of cluster-a on the server of cluster-b
        let other = route
            .path
            .replace("{server_id}", "{other_server_id}")
            .replace("{cluster_id}", "{other_cluster_id}");
        let response = call(&built, Some(Who::Manager), "GET", &other, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00030022")),
            "Manager of cluster-a on the server of cluster-b {other}: {}",
            response.text()
        );
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

/// Credentials that are no identity: nothing is decided on them, nothing reaches the agent. A
/// garbage token, an expired one, a token in the Basic scheme and the static scrape-style string
/// are 401 on all seven routes; a valid Viewer token in the `auth_token` cookie (the other way the
/// backend reads a token) is refused for its ROLE like the bearer header.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_refuse_every_credential_that_is_no_manager_identity() {
    use super::http_harness::TestRequest;
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let fixture = built.fixture.as_ref().unwrap();
    let mark = agent.mark();
    let expired = built
        .app
        .stub
        .mint(&token_spec(Who::Manager, Some(fixture)).expired());
    let viewer = built.app.stub.mint(&token_spec(Who::Viewer, Some(fixture)));
    for route in &INTEGRITY_READS {
        let path = fixture.resolve(route.path);
        let requests = [
            (
                "garbage bearer",
                TestRequest::new("GET", &path).bearer("not-a-jwt"),
            ),
            (
                "static scrape-style bearer",
                TestRequest::new("GET", &path).bearer("static-scrape-token-for-qa"),
            ),
            (
                "expired Manager bearer",
                TestRequest::new("GET", &path).bearer(&expired),
            ),
            (
                "Basic scheme",
                TestRequest::new("GET", &path).header("authorization", "Basic dTpw"),
            ),
            ("no credential", TestRequest::new("GET", &path)),
        ];
        for (label, request) in requests {
            let response = built.app.fetch(request).await;
            assert_eq!(
                response.status,
                StatusCode::UNAUTHORIZED,
                "{label} {path}: {}",
                response.text()
            );
        }
        let response = built
            .app
            .fetch(TestRequest::new("GET", &path).cookie("auth_token", &viewer))
            .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x000B000D")),
            "Viewer cookie {path}: {}",
            response.text()
        );
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

/// What a refused Viewer can infer: nothing about the ids or the agent. The whole answer (status,
/// code, text) is the same for an id that looks valid, one that is malformed, one that is far too
/// long, and one with a query string meant to move the cursor; and the answer carries nothing the
/// agent said (the fake agent answers every command with `"stub": true`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_read_routes_give_a_viewer_the_same_answer_whatever_the_ids_and_the_query_say() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    let long = "x".repeat(300);
    let families: [(&str, [String; 4]); 3] = [
        (
            "forensic report",
            [
                "report-1".to_string(),
                "..%2Fetc%2Fpasswd".to_string(),
                long.clone(),
                "report-1/chunk?offset=5&maxBytes=7".to_string(),
            ],
        ),
        (
            "watch",
            [
                "watch-1".to_string(),
                "a%20b".to_string(),
                long.clone(),
                "watch-1/snapshots?x=1".to_string(),
            ],
        ),
        (
            "diff",
            [
                "watch-1/diff/report-1".to_string(),
                "watch-1/diff/..%2Fx".to_string(),
                format!("watch-1/diff/{long}"),
                "watch-1/diff/report-1/chunk?offset=9".to_string(),
            ],
        ),
    ];
    let prefixes = [
        "/api/clusters/{cluster_id}/servers/{server_id}/web-stats/forensic-report/",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches/",
    ];
    for ((family, ids), prefix) in families.iter().zip(prefixes) {
        let mut answers = Vec::new();
        for id in ids {
            let path = format!("{prefix}{id}");
            let response = call(&built, Some(Who::Viewer), "GET", &path, None).await;
            assert_eq!(response.status, StatusCode::FORBIDDEN, "{family} {path}");
            answers.push(response.text());
        }
        assert!(
            answers.windows(2).all(|pair| pair[0] == pair[1]),
            "{family}: the refusal differs with the id: {answers:?}"
        );
        assert!(!answers[0].contains("stub"), "{family}: {}", answers[0]);
    }
    assert!(sent_since(agent, mark).is_empty());
}

/// The `audit_log` rows of `action` that carry the caller, the cluster, the
/// server and an address, and their metadata.
async fn integrity_audit(built: &Built, action: &str, user: &str) -> (String, serde_json::Value) {
    let rows = scalar(
        built,
        &format!(
            "SELECT count(*)::text FROM audit_log WHERE action = '{action}' \
             AND actor_id = '{{{user}}}' AND cluster_id = '{{cluster_id}}' \
             AND resource_type = 'Server' AND resource_id = '{{server_id}}' AND ip IS NOT NULL"
        ),
    )
    .await;
    let metadata = scalar(
        built,
        &format!(
            "SELECT metadata::text FROM audit_log WHERE action = '{action}' \
             AND actor_id = '{{{user}}}' LIMIT 1"
        ),
    )
    .await;
    (rows, json_of(&metadata))
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_audit_an_allowed_success_and_nothing_else() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let all_rows = "SELECT count(*)::text FROM audit_log";
    let seeded = scalar(&built, all_rows).await.parse::<usize>().unwrap();
    // A Viewer, an outsider, a blocked and a deleted account are refused: no row.
    for route in &INTEGRITY_WRITES {
        for (who, _) in integrity_denied(route) {
            call(&built, Some(who), route.method, route.path, route.body).await;
        }
    }
    assert_eq!(scalar(&built, all_rows).await, seeded.to_string());
    // Every allowed caller leaves one row per call: the action, the caller, the
    // cluster of the server, the server, the address and the small metadata.
    let callers = [
        (Who::Manager, "manager_user_id"),
        (Who::ClusterAdmin, "admin_user_id"),
        (Who::Owner, "owner_user_id"),
        (Who::Admin, "platform_admin_user_id"),
    ];
    let mut expected_rows = 0;
    for route in &INTEGRITY_WRITES {
        for (who, user) in callers {
            // a Manager is refused on the Admin-level routes (VEZHA-211): no row (above)
            if !integrity_allowed(route).contains(&who) {
                continue;
            }
            expected_rows += 1;
            let response = call(&built, Some(who), route.method, route.path, route.body).await;
            assert_eq!(response.status, StatusCode::OK, "{who:?} {}", route.path);
            let (rows, metadata) = integrity_audit(&built, route.action, user).await;
            assert_eq!(
                rows, "1",
                "{who:?} {}: audit rows {}",
                route.path, route.action
            );
            assert_eq!(metadata, json_of(route.audit), "{who:?} {}", route.path);
        }
    }
    assert_eq!(
        scalar(&built, all_rows).await,
        (seeded + expected_rows).to_string()
    );
    assert_eq!(
        expected_rows,
        9 * 4 - 3,
        "nine routes, four callers, minus the three Managers"
    );
    // A call the agent fails is not an action that happened: no row.
    let dirs = TestDirs::create();
    let failing = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Failure),
        &dirs,
    )
    .await;
    for route in &INTEGRITY_WRITES {
        let response = call(
            &failing,
            Some(Who::Owner),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{}",
            route.path
        );
    }
    assert_eq!(scalar(&failing, all_rows).await, seeded.to_string());
}

/// The real agent answers `success: true` to every integrity and forensic command and
/// reports a refusal INSIDE the output (`{"ok":false,"error":...}`, or a bare
/// `{"error":...}` for a diff). The route passes that reply through, but the operation did
/// not happen, so it must leave no audit row (VEZHA-104 tech lead review).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_do_not_audit_an_operation_the_agent_refused() {
    let expected = [
        (
            super::characterization::AgentReply::Refused,
            serde_json::json!({"ok": false, "error": "watch not found"}),
        ),
        (
            super::characterization::AgentReply::ErrorOnly,
            serde_json::json!({"error": "from snapshot not found: baseline"}),
        ),
    ];
    for (reply, body) in expected {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::Nats(reply), &dirs).await;
        let all_rows = "SELECT count(*)::text FROM audit_log";
        let seeded = scalar(&built, all_rows).await;
        for route in &INTEGRITY_WRITES {
            let response = call(
                &built,
                Some(Who::Owner),
                route.method,
                route.path,
                route.body,
            )
            .await;
            // the reply is passed through as it always was ...
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{reply:?} {}: {}",
                route.path,
                response.text()
            );
            assert_eq!(response.json(), body, "{reply:?} {}", route.path);
        }
        // ... but nothing was done on the host, so nothing is recorded
        assert_eq!(scalar(&built, all_rows).await, seeded, "{reply:?}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_write_does_not_fail_an_integrity_write() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    // with the table in place the same call is audited (so this test is about the audit
    // write failing, not about an action nobody audits)
    let seeded = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    let first = &INTEGRITY_WRITES[2];
    let response = call(
        &built,
        Some(Who::Owner),
        first.method,
        first.path,
        first.body,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        (seeded.parse::<usize>().unwrap() + 1).to_string()
    );
    // the audit table is gone: the insert fails on every call (own database copy)
    let client = connect_postgres(
        built.app.db.as_ref().expect("a database").url(),
        "streaming-suite-probe",
    )
    .await
    .expect("connect the probe");
    client
        .batch_execute("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
        .await
        .expect("rename the audit table");
    let nats = built.nats.as_ref().unwrap();
    for route in &INTEGRITY_WRITES {
        let before = nats.published_on("vezha.cmd.").len();
        let response = call(
            &built,
            Some(Who::Owner),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{}: {}",
            route.path,
            response.text()
        );
        assert_eq!(
            nats.published_on("vezha.cmd.").len(),
            before + 1,
            "{}",
            route.path
        );
    }
}

/// Calls a write route as the Owner and lets the backend's own 30 s command timeout pass. The
/// clock is moved by hand: once `command_is_out` says the command has left, the handler only waits
/// on that timer, so 29 s must not end it and 31 s must. It is resumed before the request is
/// awaited, because what follows (the audit row) is real database I/O that a paused clock would
/// hurry along with its auto-advance.
async fn call_through_the_command_timeout(
    built: &Built,
    route: &IntegrityWrite,
    command_is_out: impl std::future::Future<Output = ()>,
) -> super::http_harness::HttpResponse {
    let request = call(
        built,
        Some(Who::Owner),
        route.method,
        route.path,
        route.body,
    );
    through_the_command_wait(route.path, request, command_is_out).await
}

/// The clock work of [`call_through_the_command_timeout`] for any request (BERSERK run 2 stage 3:
/// it was written out twice, here and in `qa151`): the request must not answer before the command
/// is out, must be still pending after 29 s and is awaited after 31 s, with the clock resumed.
async fn through_the_command_wait(
    label: &str,
    request: impl std::future::Future<Output = super::http_harness::HttpResponse>,
    command_is_out: impl std::future::Future<Output = ()>,
) -> super::http_harness::HttpResponse {
    tokio::pin!(request);
    tokio::select! {
        response = &mut request => panic!(
            "{label}: the route answered before the command was sent: {}",
            response.status
        ),
        _ = command_is_out => {}
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        futures_util::poll!(&mut request).is_pending(),
        "{label}: the wait ended after 29 s"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    request.await
}

/// The row of an integrity / forensic write whose outcome is unknown (VEZHA-211): the audit
/// action of the route, the caller, the cluster and the server of the path and the client IP like
/// every row of the nine routes, and as metadata the SAME ids as a successful row plus
/// `"outcome": "unknown"` and a fixed `"reason"`; never what the agent said.
async fn assert_unknown_outcome_row(
    built: &Built,
    route: &IntegrityWrite,
    reason: &str,
    agent_text: &str,
) {
    let (rows, metadata) = integrity_audit(built, route.action, "owner_user_id").await;
    assert_eq!(rows, "1", "{}: audit rows {}", route.path, route.action);
    let mut expected = json_of(route.audit);
    expected["outcome"] = serde_json::json!("unknown");
    expected["reason"] = serde_json::json!(reason);
    assert_eq!(metadata, expected, "{}", route.path);
    assert!(
        !metadata.to_string().contains(agent_text),
        "{}: the row carries what the agent said: {metadata}",
        route.path
    );
}

/// A call that ended in the 30 s timeout on the local stream did send its command: the agent may
/// have run it. It answers the 504 it always did, and leaves one row marked `unknown`.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_writes_that_time_out_on_the_local_stream_leave_an_outcome_unknown_row() {
    let (built, _dirs) = agent_app(AgentScript::Silent).await;
    let agent = built.agent.as_ref().unwrap();
    let all_rows = "SELECT count(*)::text FROM audit_log";
    let seeded = scalar(&built, all_rows).await.parse::<usize>().unwrap();
    for route in &INTEGRITY_WRITES {
        let mark = agent.mark();
        let response = call_through_the_command_timeout(
            &built,
            route,
            agent.wait_for("the command at the silent agent", mark, STEP, |r| {
                matches!(r, Received::Command { command_type, .. } if *command_type == route.command_type)
                    .then_some(())
            }),
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::GATEWAY_TIMEOUT, Some("0x000D0013")),
            "{}: {}",
            route.path,
            response.text()
        );
        assert!(
            response.text().contains("Command timed out"),
            "{}",
            response.text()
        );
        assert_unknown_outcome_row(&built, route, "timeout", "Command timed out").await;
    }
    assert_eq!(
        scalar(&built, all_rows).await,
        (seeded + INTEGRITY_WRITES.len()).to_string()
    );
}

/// The same over the NATS relay (the agent is on another node): the relay times out at 30 s after
/// the publish (504 `0x000D0015`).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_writes_that_time_out_on_the_nats_relay_leave_an_outcome_unknown_row() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Silent),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    for route in &INTEGRITY_WRITES {
        let before = nats.published_on("vezha.cmd.").len();
        let response = call_through_the_command_timeout(
            &built,
            route,
            eventually("the command on the relay", || {
                nats.published_on("vezha.cmd.").len() > before
            }),
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::GATEWAY_TIMEOUT, Some("0x000D0015")),
            "{}: {}",
            route.path,
            response.text()
        );
        assert_unknown_outcome_row(&built, route, "timeout", "Command timed out").await;
    }
}

/// An agent that answered `success` with an output that is not JSON (502 `0x000D0034`), or a
/// relay reply that is no command result at all (502 `0x00FF000D`; both were a 500 before the
/// VEZHA-151 fix batch: the answer did not come back intact, the backend itself did not fail),
/// has run the command: the row is marked `unknown`, and neither the output nor the parse error
/// is in it.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_writes_with_an_unparsable_agent_reply_leave_an_outcome_unknown_row() {
    use super::characterization::AgentReply;
    for (reply, code, agent_text) in [
        (AgentReply::NotJson, "0x000D0034", "this is not json"),
        (
            AgentReply::BadEnvelope,
            "0x00FF000D",
            "this is not an envelope",
        ),
    ] {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::Nats(reply), &dirs).await;
        for route in &INTEGRITY_WRITES {
            let response = call(
                &built,
                Some(Who::Owner),
                route.method,
                route.path,
                route.body,
            )
            .await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_GATEWAY, Some(code)),
                "{reply:?} {}: {}",
                route.path,
                response.text()
            );
            assert_unknown_outcome_row(&built, route, "unparsable_reply", agent_text).await;
            assert_unknown_outcome_row(&built, route, "unparsable_reply", "expected value").await;
        }
    }
}

/// What does NOT leave a row (VEZHA-142 policy, VEZHA-211): a call the agent failed, refused or
/// could not be reached for, and an unknown-outcome error that is not one (the agent said
/// `success: false`). Refused callers are covered by the tests of the gates.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_writes_that_certainly_did_not_run_leave_no_row() {
    use super::characterization::AgentReply;
    // success=false from the agent (500 0x000D0033): did not run
    let dirs = TestDirs::create();
    let failing = build_database_app(&SUITE, Env::Nats(AgentReply::Failure), &dirs).await;
    let seeded = scalar(&failing, "SELECT count(*)::text FROM audit_log").await;
    for route in &INTEGRITY_WRITES {
        let response = call(
            &failing,
            Some(Who::Owner),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(
            code_of(&response).as_deref(),
            Some("0x000D0033"),
            "{}: {}",
            route.path,
            response.text()
        );
    }
    assert_eq!(
        scalar(&failing, "SELECT count(*)::text FROM audit_log").await,
        seeded
    );
    // no agent reachable at all (502 0x000D0011: nothing was sent): the plain app has neither a
    // hub agent nor a relay
    let dirs = TestDirs::create();
    let offline = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let seeded = scalar(&offline, "SELECT count(*)::text FROM audit_log").await;
    for route in &INTEGRITY_WRITES {
        let response = call(
            &offline,
            Some(Who::Owner),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::BAD_GATEWAY, Some("0x000D0011")),
            "{}: {}",
            route.path,
            response.text()
        );
    }
    assert_eq!(
        scalar(&offline, "SELECT count(*)::text FROM audit_log").await,
        seeded
    );
}

/// The no-op policy (VEZHA-211): `{"ok":true,"note":"watch did not exist"}` for a watch delete and
/// `{"ok":true,"started":false,"busy":true}` for a snapshot run are accepted replies that the
/// caller gets unchanged, but nothing happened on the host, so they are NOT audited as actions
/// (the same rule as a refusal, VEZHA-142); the other seven writes with a plain `{"ok":true}` are.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_writes_the_agent_reports_as_no_ops_leave_no_row() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::NoOp),
        &dirs,
    )
    .await;
    let all_rows = "SELECT count(*)::text FROM audit_log";
    let seeded = scalar(&built, all_rows).await.parse::<usize>().unwrap();
    for route in &INTEGRITY_WRITES {
        let response = call(
            &built,
            Some(Who::Owner),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{}", route.path);
        let expected = match route.command_type {
            26 => serde_json::json!({"ok": true, "note": "watch did not exist"}),
            23 => serde_json::json!({"ok": true, "note": "report not found"}),
            33 => serde_json::json!({"ok": true, "started": false, "busy": true}),
            _ => serde_json::json!({"ok": true}),
        };
        assert_eq!(response.json(), expected, "{}", route.path);
        let rows = scalar(
            &built,
            &format!(
                "SELECT count(*)::text FROM audit_log WHERE action = '{}' \
                 AND actor_id = '{{owner_user_id}}'",
                route.action
            ),
        )
        .await;
        let is_no_op = matches!(route.command_type, 23 | 26 | 33);
        assert_eq!(
            rows,
            if is_no_op { "0" } else { "1" },
            "{}: {}",
            route.path,
            route.action
        );
    }
    assert_eq!(
        scalar(&built, all_rows).await,
        (seeded + INTEGRITY_WRITES.len() - 3).to_string()
    );
}

// ---------------------------------------------------------------------------------------------
// VEZHA-211 QA: the writes under role changes, roles of other clusters, credentials that are no
// identity, a Manager's reach, and an agent that goes away mid-command.
// ---------------------------------------------------------------------------------------------

/// Commands that have left the backend for the agent of `built` (local stream or relay).
fn integrity_commands_out(built: &Built) -> usize {
    match (built.agent.as_ref(), built.nats.as_ref()) {
        (Some(agent), _) => sent_since(agent, 0).len(),
        (None, Some(nats)) => nats.published_on("vezha.cmd.").len(),
        _ => panic!("an app with an agent or a relay"),
    }
}

/// Status and code of each of the nine writes as `who`.
async fn integrity_write_outcomes(built: &Built, who: Who) -> Vec<(u16, Option<String>)> {
    let mut out = Vec::new();
    for route in &INTEGRITY_WRITES {
        let response = call(built, Some(who), route.method, route.path, route.body).await;
        out.push((response.status.as_u16(), code_of(&response)));
    }
    out
}

/// What the nine writes must answer to a caller of the cluster role `role` (`Viewer`, a string no
/// role is, `Manager`, `Admin`) or to somebody who is no member (`Outsider`), and how many
/// commands that sends to the agent.
fn integrity_expected(role: &str) -> (Vec<(u16, Option<String>)>, usize) {
    let outcomes: Vec<(u16, Option<String>)> = INTEGRITY_WRITES
        .iter()
        .map(|route| match role {
            "Admin" => (200, None),
            "Manager" if !route.admin_only => (200, None),
            "Outsider" => (403, Some("0x00030022".to_string())),
            _ => (403, Some(integrity_role_code(route).to_string())),
        })
        .collect();
    let sent = outcomes.iter().filter(|(status, _)| *status == 200).count();
    (outcomes, sent)
}

/// The role of the caller is read on EVERY request: a change in `cluster_members` takes effect on
/// the next call in both directions, an Admin demoted to Manager loses the three blinding writes
/// at once and keeps the other six, an odd role string never passes, and a removed member is an
/// outsider. Nothing is sent for a refused call (local stream and relay alike).
async fn integrity_writes_follow_role_changes(built: Built) {
    let fixture = built.fixture.as_ref().expect("a database app");
    let set_role = |role: &str| {
        fixture.resolve(&format!(
            "UPDATE cluster_members SET role = '{role}' WHERE user_id = '{{user_id}}' AND cluster_id = '{{cluster_id}}'"
        ))
    };
    for (step, role, expect) in [
        ("as a Viewer", "Viewer", "Viewer"),
        ("promoted to Manager", "Manager", "Manager"),
        ("promoted to Admin", "Admin", "Admin"),
        ("demoted to Manager", "Manager", "Manager"),
        ("demoted to Viewer", "Viewer", "Viewer"),
        ("an unknown role", "Superuser", "Viewer"),
        ("a lower-case role", "admin", "Viewer"),
        ("Admin again", "Admin", "Admin"),
    ] {
        run_sql(&built, step, &set_role(role)).await;
        let before = integrity_commands_out(&built);
        let (expected, sent) = integrity_expected(expect);
        assert_eq!(
            integrity_write_outcomes(&built, Who::Viewer).await,
            expected,
            "{step}"
        );
        assert_eq!(
            integrity_commands_out(&built) - before,
            sent,
            "{step}: commands that reached the agent"
        );
    }
    // removed from the cluster: an outsider at once
    run_sql(
        &built,
        "remove",
        &fixture.resolve(
            "DELETE FROM cluster_members WHERE user_id = '{user_id}' AND cluster_id = '{cluster_id}'",
        ),
    )
    .await;
    let before = integrity_commands_out(&built);
    let (expected, sent) = integrity_expected("Outsider");
    assert_eq!(
        integrity_write_outcomes(&built, Who::Viewer).await,
        expected,
        "removed from the cluster"
    );
    assert_eq!(integrity_commands_out(&built) - before, sent);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_follow_a_role_change_on_the_next_request() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    integrity_writes_follow_role_changes(built).await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_follow_a_role_change_on_the_next_request_over_the_relay() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    integrity_writes_follow_role_changes(built).await;
}

/// A role in ANOTHER cluster is worth nothing on the nine writes: the gate takes the cluster from
/// the server, not from the path. A Manager of cluster-a who is Admin of cluster-b is still
/// refused the three blinding writes on web-01 (whatever cluster the path names); a Viewer of
/// cluster-a who is Admin of cluster-b stays a Viewer; the Admin of cluster-a is an outsider on
/// the server of cluster-b; an Admin of cluster-b alone is an outsider on web-01. Nothing is sent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_give_a_role_in_another_cluster_no_weight() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let fixture = built.fixture.as_ref().unwrap();
    run_sql(
        &built,
        "admins of cluster-b",
        &fixture.resolve(
            "INSERT INTO cluster_members (cluster_id, user_id, role) VALUES \
             ('{other_cluster_id}', '{outsider_user_id}', 'Admin'), \
             ('{other_cluster_id}', '{manager_user_id}', 'Admin'), \
             ('{other_cluster_id}', '{user_id}', 'Admin')",
        ),
    )
    .await;
    let before = integrity_commands_out(&built);
    for route in &INTEGRITY_WRITES {
        for path in [
            route.path.to_string(),
            route.path.replace("{cluster_id}", "{other_cluster_id}"),
        ] {
            let mut cases = vec![
                (Who::Outsider, "0x00030022"),
                (Who::Viewer, integrity_role_code(route)),
            ];
            if route.admin_only {
                cases.push((Who::Manager, "0x000B000E"));
            }
            for (who, code) in cases {
                let response = call(&built, Some(who), route.method, &path, route.body).await;
                if path != route.path {
                    // VEZHA-145: the path of another cluster is the answer of an unknown server
                    assert_eq!(
                        (response.status, code_of(&response).as_deref()),
                        (StatusCode::NOT_FOUND, Some("0x00030024")),
                        "{who:?} {} {path}: {}",
                        route.method,
                        response.text()
                    );
                    continue;
                }
                assert_eq!(
                    (response.status, code_of(&response).as_deref()),
                    (StatusCode::FORBIDDEN, Some(code)),
                    "{who:?} (Admin of cluster-b) {} {path}: {}",
                    route.method,
                    response.text()
                );
            }
        }
        // the Admin of cluster-a on the server of cluster-b
        let other = route
            .path
            .replace("{server_id}", "{other_server_id}")
            .replace("{cluster_id}", "{other_cluster_id}");
        let response = call(
            &built,
            Some(Who::ClusterAdmin),
            route.method,
            &other,
            route.body,
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::FORBIDDEN, Some("0x00030022")),
            "Admin of cluster-a on the server of cluster-b {other}: {}",
            response.text()
        );
    }
    assert_eq!(
        integrity_commands_out(&built),
        before,
        "a refused call reached the agent"
    );
}

/// Credentials that are no identity on the nine writes: a garbage token, a static scrape-style
/// string, an expired Manager token, the Basic scheme and no credential at all are 401 and decide
/// nothing; nothing reaches the agent.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn integrity_write_routes_refuse_every_credential_that_is_no_identity() {
    use super::http_harness::TestRequest;
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let fixture = built.fixture.as_ref().unwrap();
    let expired = built
        .app
        .stub
        .mint(&token_spec(Who::Owner, Some(fixture)).expired());
    let before = integrity_commands_out(&built);
    for route in &INTEGRITY_WRITES {
        let path = fixture.resolve(route.path);
        let with_body = |request: TestRequest| match route.body {
            Some(body) => request.json_body(&fixture.resolve(body)),
            None => request,
        };
        let requests = [
            (
                "garbage bearer",
                with_body(TestRequest::new(route.method, &path).bearer("not-a-jwt")),
            ),
            (
                "static scrape-style bearer",
                with_body(
                    TestRequest::new(route.method, &path).bearer("static-scrape-token-for-qa"),
                ),
            ),
            (
                "expired Owner bearer",
                with_body(TestRequest::new(route.method, &path).bearer(&expired)),
            ),
            (
                "Basic scheme",
                with_body(
                    TestRequest::new(route.method, &path).header("authorization", "Basic dTpw"),
                ),
            ),
            (
                "no credential",
                with_body(TestRequest::new(route.method, &path)),
            ),
        ];
        for (label, request) in requests {
            let response = built.app.fetch(request).await;
            assert_eq!(
                response.status,
                StatusCode::UNAUTHORIZED,
                "{label} {} {path}: {}",
                route.method,
                response.text()
            );
        }
    }
    assert_eq!(
        integrity_commands_out(&built),
        before,
        "a refused call reached the agent"
    );
}

/// What a Manager can put on the wire through the nine writes is the six non-blinding commands,
/// and the watch CREATE cannot be turned into an update: whatever the body says (a watch id in
/// any spelling, a path that is already watched), the parameters of command 25 carry no
/// `watch_id`, which is what makes the agent create a NEW watch with a new id instead of
/// replacing the includes / excludes of an existing one (the blinding that the Admin gate on the
/// update exists to stop).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_manager_reaches_only_the_non_blinding_commands_and_a_create_never_names_a_watch() {
    let (built, _dirs) = agent_app(AgentScript::Json).await;
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    for route in INTEGRITY_WRITES.iter().filter(|r| !r.admin_only) {
        let response = call(
            &built,
            Some(Who::Manager),
            route.method,
            route.path,
            route.body,
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{}", route.path);
    }
    // the create again, with every field that could name an existing watch
    let smuggled = r#"{"path":"/etc/nginx","name":"dup","includes":[],"excludes":["**"],
        "watch_id":"11111111-1111-1111-1111-111111111111","watchId":"11111111-1111-1111-1111-111111111111",
        "id":"11111111-1111-1111-1111-111111111111"}"#;
    let response = call(
        &built,
        Some(Who::Manager),
        "POST",
        "/api/clusters/{cluster_id}/servers/{server_id}/integrity/watches",
        Some(smuggled),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let mut types: Vec<i32> = Vec::new();
    for sent in sent_since(agent, mark) {
        let Received::Command {
            command_type,
            params,
            ..
        } = sent
        else {
            continue;
        };
        types.push(command_type);
        if command_type == 25 {
            assert!(
                !params.contains_key("watch_id"),
                "a watch create named a watch: {params:?}"
            );
        }
    }
    let mut kept: Vec<i32> = INTEGRITY_WRITES
        .iter()
        .filter(|r| !r.admin_only)
        .map(|r| r.command_type)
        .collect();
    kept.push(25);
    types.sort_unstable();
    kept.sort_unstable();
    assert_eq!(types, kept);
    for blinding in [26, 27] {
        assert!(
            !types.contains(&blinding),
            "a Manager sent command {blinding}"
        );
    }
}

/// An agent that goes away while a command is out makes the hub drop the waiter of its stream at
/// once (VEZHA-248; before, the waiter stayed registered until the 30 s timer ended the call in the
/// 504 `0x000D0013` and a `timeout` row): the call ends in the 502 `0x000D0008` (a 500 before VEZHA-151) "Command waiter
/// dropped", with the same shape as every other hub error of that code, and leaves the `reply_lost`
/// row (the command was sent, the way back is lost). The clock is NOT moved: a hub that left the
/// waiter to its timer would fail the bound of the wait.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn an_agent_that_disconnects_mid_command_answers_at_once_with_the_waiter_dropped_502() {
    let (mut built, _dirs) = agent_app(AgentScript::Silent).await;
    let mut agent = built.agent.take().expect("the fake agent");
    let route = INTEGRITY_WRITES
        .iter()
        .find(|r| r.action == "IntegrityWatchUpdate")
        .unwrap();
    let mark = agent.mark();
    let request = call(
        &built,
        Some(Who::Owner),
        route.method,
        route.path,
        route.body,
    );
    tokio::pin!(request);
    tokio::select! {
        response = &mut request => panic!(
            "{}: the route answered before the command was sent: {}",
            route.path,
            response.status
        ),
        _ = async {
            agent
                .wait_for("the command at the silent agent", mark, STEP, |r| {
                    matches!(r, Received::Command { command_type, .. } if *command_type == route.command_type)
                        .then_some(())
                })
                .await;
            agent.disconnect();
        } => {}
    }
    // real time, a bound far below the 30 s of the command timer
    let response = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("the call did not end at once: the waiter of the ended stream was not dropped");
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::BAD_GATEWAY, Some("0x000D0008")),
        "{}",
        response.text()
    );
    assert!(
        response.text().contains("Command waiter dropped"),
        "{}",
        response.text()
    );
    assert_unknown_outcome_row(&built, route, "reply_lost", "Command waiter dropped").await;
    // and the row reads back through the audit route as the platform admin and the Owner, with the
    // fixed vocabulary only; a Manager may not read the log at all
    for who in [Who::Admin, Who::Owner] {
        let response = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/audit",
            None,
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{who:?}: {}",
            response.text()
        );
        let items = response.json()["items"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let row = items
            .iter()
            .find(|item| item["action"] == route.action)
            .unwrap_or_else(|| panic!("{who:?}: no {} row in {items:?}", route.action));
        assert_eq!(row["metadata"]["outcome"], "unknown", "{who:?}: {row}");
        assert_eq!(row["metadata"]["reason"], "reply_lost", "{who:?}: {row}");
        assert!(!row.to_string().contains("Command waiter dropped"), "{row}");
    }
    let response = call(
        &built,
        Some(Who::Manager),
        "GET",
        "/api/clusters/{cluster_id}/audit",
        None,
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::FORBIDDEN,
        "{}",
        response.text()
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn service_container_and_prune_commands_ride_nats_when_the_agent_is_on_another_node() {
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    // VEZHA-198: the service-control route is not in this list: it answers 501 and publishes
    // nothing (`control_routes_refuse_a_viewer_before_anything_is_published_...`)
    for (method, path, expected_type, expected_params) in [
        (
            "POST",
            CONTAINER_RESTART,
            14,
            serde_json::json!({"container_id": "c0ffee0123"}),
        ),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/logs?tail=25",
            15,
            serde_json::json!({"container_id": "c0ffee0123", "tail": "25"}),
        ),
        ("POST", PRUNE, 18, serde_json::json!({})),
    ] {
        let before = built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .len();
        let response = call(&built, Some(Who::Owner), method, path, None).await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{path}: {}",
            response.text()
        );
        assert_eq!(response.json()["success"], true, "{path}");
        assert_eq!(
            response.json()["output"],
            serde_json::json!({"stub": true, "commandType": expected_type}).to_string(),
            "{path}"
        );
        let relayed = built.nats.as_ref().unwrap().published_on("vezha.cmd.");
        assert_eq!(relayed.len(), before + 1, "{path}");
        let command = relayed.last().unwrap();
        assert_eq!(command.subject, format!("vezha.cmd.{server}"));
        assert_eq!(
            command.json(),
            serde_json::json!({"command_type": expected_type, "params": expected_params}),
            "{path}"
        );
    }
}

// ---- VEZHA-196: the container id, the service name and `tail` are checked ----------------------
//
// Every segment below is written as it travels in the URL (percent-encoded): the router decodes it
// once before a handler sees it, so `%2F` reaches the handler as `/` and `%3F` as `?`. The agent
// builds its Docker API path from the decoded id (`/containers/{id}/{action}`), which is how the
// first three ids read a container's environment and a file out of it and turn a `restart` into a
// `pause` against a real dockerd (the VEZHA-137 tech lead review; the real-dockerd proof of this
// ticket). The same table, as decoded text, is in `docker_input_tests.rs` (plain tier) and in the
// agent's `process/docker_input.rs`.

const ERR_CONTAINER_ID: &str = "0x00030027";
const ERR_SERVICE_NAME: &str = "0x00030028";
const ERR_LOG_TAIL: &str = "0x00030029";
const MSG_CONTAINER_ID: &str = "Invalid container id; use 1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit";
const MSG_SERVICE_NAME: &str = "Invalid service name; use 1 to 256 letters, digits, ':', '_', '.', '@', '\\' or '-', starting with a letter, digit or '_'";
const MSG_LOG_TAIL: &str = "Invalid tail; use a whole number from 0 to 10000";

/// Container id segments that are not a Docker container id or name, with what each one tries.
fn bad_container_ids() -> Vec<(&'static str, String)> {
    let mut ids: Vec<(&'static str, String)> = [
        // the router matches an empty segment, so the handler sees an empty id
        ("empty", ""),
        ("inspect query (reads Env)", "web%2Fjson%3Fx%3D"),
        (
            "archive query (reads a file)",
            "web%2Farchive%3Fpath%3D%2Fetc%2Fhostname%26x%3D",
        ),
        ("pause query (restart becomes pause)", "web%2Fpause%3Fx%3D"),
        ("kill through the path", "web%2Fkill%3Fsignal%3D9%26x%3D"),
        ("a leading dash option", "--privileged"),
        ("a single dash", "-"),
        ("a leading dash short option", "-it"),
        ("a space and an option", "web%20--privileged%20%24%28id%29"),
        ("a space", "a%20b"),
        ("a tab", "a%09b"),
        ("a trailing newline", "web%0A"),
        ("a NUL inside", "a%00b"),
        ("a NUL alone", "%00"),
        ("unicode", "caf%C3%A9"),
        ("a non-ASCII digit", "%D9%A1"),
        ("dot", "."),
        ("dot dot", ".."),
        ("a leading dot", ".hidden"),
        ("a leading underscore", "_x"),
        ("dot dot slash", "..%2F..%2Fetc"),
        ("a slash", "a%2Fb"),
        ("a backslash", "a%5Cb"),
        ("a question mark", "a%3Fb"),
        ("an ampersand", "a%26b"),
        ("a hash", "a%23b"),
        ("an equals sign", "a%3Db"),
        ("a semicolon", "a%3Bb"),
        ("a plus", "a%2Bb"),
        ("a percent sign", "a%25b"),
        ("a double-encoded slash", "a%252Fb"),
        ("an image tag", "web%3Alatest"),
        ("an at sign", "a%40sha256"),
        ("a quote", "a%27b"),
    ]
    .into_iter()
    .map(|(what, segment)| (what, segment.to_string()))
    .collect();
    ids.push(("129 characters", "a".repeat(129)));
    ids
}

/// Container ids and names that must keep working: the 64-hex id the agent reports, a name with
/// `_`, `.` and `-`, the shortest ones and the longest (128).
fn valid_container_ids() -> Vec<(&'static str, String)> {
    vec![
        ("a short hex id", "c0ffee0123".to_string()),
        ("a 64-hex id", "0123456789abcdef".repeat(4)),
        ("a name with ._-", "my-app_1.web".to_string()),
        ("a compose name", "Stack-Web_1".to_string()),
        ("one letter", "a".to_string()),
        ("one digit", "0".to_string()),
        ("128 characters", "a".repeat(128)),
    ]
}

/// Service names (and the units behind them) that are not a systemd or launchd name.
fn bad_service_names() -> Vec<(&'static str, String)> {
    let mut names: Vec<(&'static str, String)> = [
        ("a command after a semicolon", "nginx%3B%20rm%20-rf%20%2F"),
        ("a leading dash option", "--now"),
        ("a single dash", "-"),
        ("a space", "a%20b"),
        ("a tab", "a%09b"),
        ("a newline", "a%0Ab"),
        ("a NUL", "a%00b"),
        ("unicode", "caf%C3%A9"),
        ("a slash", "a%2Fb"),
        ("a path", "..%2F..%2Fetc%2Fpasswd"),
        ("a question mark", "a%3Fb"),
        ("a command substitution", "a%24%28id%29"),
        ("a backtick", "a%60id%60"),
        ("a pipe", "a%7Cb"),
        ("an ampersand", "a%26b"),
        ("a quote", "a%22b"),
        ("a percent sign", "a%25b"),
        ("a leading dot", ".a"),
        ("a leading colon", "%3Aa"),
    ]
    .into_iter()
    .map(|(what, segment)| (what, segment.to_string()))
    .collect();
    names.push(("257 characters", "a".repeat(257)));
    names
}

/// Service names that must keep working, decoded as the handler sees them.
fn valid_service_names() -> Vec<(&'static str, String, String)> {
    vec![
        (
            "a plain unit",
            "nginx.service".into(),
            "nginx.service".into(),
        ),
        (
            "a hyphen",
            "systemd-journald.service".into(),
            "systemd-journald.service".into(),
        ),
        (
            "an instance",
            "getty@tty1.service".into(),
            "getty@tty1.service".into(),
        ),
        (
            "a user instance",
            "user@1000.service".into(),
            "user@1000.service".into(),
        ),
        (
            "an escaped unit (backslash)",
            "systemd-fsck@dev-disk-by%5Cx2duuid-1234.service".into(),
            "systemd-fsck@dev-disk-by\\x2duuid-1234.service".into(),
        ),
        (
            "a launchd label",
            "com.apple.metadata.mds".into(),
            "com.apple.metadata.mds".into(),
        ),
        ("a colon", "a:b.service".into(), "a:b.service".into()),
        ("a leading underscore", "_a".into(), "_a".into()),
        ("256 characters", "a".repeat(256), "a".repeat(256)),
    ]
}

fn container_path(segment: &str, action: &str) -> String {
    format!(
        "/api/clusters/{{cluster_id}}/servers/{{server_id}}/docker/containers/{segment}/{action}"
    )
}

fn logs_path(segment: &str, query: &str) -> String {
    container_path(segment, &format!("logs{query}"))
}

fn service_path(segment: &str, action: &str) -> String {
    format!("/api/clusters/{{cluster_id}}/servers/{{server_id}}/services/{segment}/{action}")
}

/// `who` is answered a 400 with `code` and `message` (and the message names nothing the caller
/// sent), and the agent, which answers every command it gets, was sent NOTHING.
async fn assert_refused_400(
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    code: &str,
    message: &str,
    what: &str,
) {
    let agent = built.agent.as_ref().expect("a fake agent");
    let mark = agent.mark();
    let response = call(built, Some(who), method, path, None).await;
    assert_eq!(
        (response.status, code_of(&response).as_deref()),
        (StatusCode::BAD_REQUEST, Some(code)),
        "{what}: {who:?} {method} {path}: {}",
        response.text()
    );
    assert_eq!(
        response.json()["error"],
        message,
        "{what}: {who:?} {method} {path}"
    );
    assert!(
        sent_since(agent, mark).is_empty(),
        "{what}: {who:?} {method} {path}: a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

/// What the agent was sent since `mark` that a call could have caused: commands and tunnel bytes.
/// The hub also pushes a `ConfigUpdate` and a `PolicyUpdate` after the agent registers, on its own
/// schedule (late under CPU load: the planted-failure and flakiness runs of the VEZHA-196 QA saw them
/// land inside a refused call's window), so they are not counted: they are not the call's doing.
fn sent_since(agent: &fake_agent::FakeAgent, mark: usize) -> Vec<Received> {
    agent
        .received_since(mark)
        .into_iter()
        .filter(|r| !matches!(r, Received::ConfigUpdate { .. } | Received::PolicyUpdate))
        .collect()
}

/// `who` gets a 200 and the agent got EXACTLY ONE command, `command_type` with `params`.
async fn assert_one_command(
    built: &Built,
    who: Who,
    method: &str,
    path: &str,
    command_type: i32,
    params: serde_json::Value,
    what: &str,
) {
    let agent = built.agent.as_ref().expect("a fake agent");
    let mark = agent.mark();
    let response = call(built, Some(who), method, path, None).await;
    if path.contains("/services/") {
        // VEZHA-198: the agent has no service control; a valid, allowed call is answered with
        // the fixed 501 and sends the agent NOTHING (the name and the role were accepted: the
        // answer is the 501 and not a 400 / 403)
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::NOT_IMPLEMENTED, Some("0x00030030")),
            "{what}: {who:?} {method} {path}: {}",
            response.text()
        );
        assert!(
            sent_since(agent, mark).is_empty(),
            "{what}: {who:?} {method} {path}: the 501 reached the agent: {:?}",
            sent_since(agent, mark)
        );
        return;
    }
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{what}: {who:?} {method} {path}: {}",
        response.text()
    );
    let sent = sent_since(agent, mark);
    let [
        Received::Command {
            command_type: got,
            params: got_params,
            ..
        },
    ] = sent.as_slice()
    else {
        panic!("{what}: {method} {path}: expected exactly one command, got {sent:?}");
    };
    assert_eq!(*got, command_type, "{what}: {path}");
    assert_eq!(
        serde_json::to_value(got_params).unwrap(),
        params,
        "{what}: {path}"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_ids_outside_the_docker_charset_are_a_400_on_logs_and_control_and_never_reach_the_agent()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    for (what, segment) in bad_container_ids() {
        // control needs Manager, the logs Admin: the right role for each route is refused for the id
        // alone, whatever the action or the query
        for (who, method, path) in [
            (Who::Manager, "POST", container_path(&segment, "restart")),
            (Who::Owner, "POST", container_path(&segment, "restart")),
            (Who::ClusterAdmin, "GET", logs_path(&segment, "")),
            (Who::Admin, "GET", logs_path(&segment, "?tail=5")),
        ] {
            assert_refused_400(
                &built,
                who,
                method,
                &path,
                ERR_CONTAINER_ID,
                MSG_CONTAINER_ID,
                what,
            )
            .await;
        }
    }
    // start and stop take the same road as restart
    for action in ["start", "stop"] {
        for segment in [
            "web%2Fjson%3Fx%3D",
            "web%2Farchive%3Fpath%3D%2Fetc%2Fhostname%26x%3D",
            "web%2Fpause%3Fx%3D",
        ] {
            assert_refused_400(
                &built,
                Who::Owner,
                "POST",
                &container_path(segment, action),
                ERR_CONTAINER_ID,
                MSG_CONTAINER_ID,
                action,
            )
            .await;
        }
    }
    // the ids that must keep working reach the agent unchanged, as the one command
    for (what, id) in valid_container_ids() {
        for action in ["start", "stop", "restart"] {
            let command = match action {
                "start" => 12,
                "stop" => 13,
                _ => 14,
            };
            assert_one_command(
                &built,
                Who::Manager,
                "POST",
                &container_path(&id, action),
                command,
                serde_json::json!({ "container_id": id }),
                what,
            )
            .await;
        }
        assert_one_command(
            &built,
            Who::Admin,
            "GET",
            &logs_path(&id, ""),
            LOGS_COMMAND,
            serde_json::json!({ "container_id": id, "tail": "1000" }),
            what,
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn service_names_that_are_not_a_unit_name_are_a_400_and_never_reach_the_agent() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    for (what, segment) in bad_service_names() {
        for who in [Who::Manager, Who::Owner] {
            assert_refused_400(
                &built,
                who,
                "POST",
                &service_path(&segment, "restart"),
                ERR_SERVICE_NAME,
                MSG_SERVICE_NAME,
                what,
            )
            .await;
        }
    }
    for action in ["start", "stop"] {
        assert_refused_400(
            &built,
            Who::Owner,
            "POST",
            &service_path("nginx%3B%20rm%20-rf%20%2F", action),
            ERR_SERVICE_NAME,
            MSG_SERVICE_NAME,
            action,
        )
        .await;
    }
    for (what, segment, decoded) in valid_service_names() {
        for (action, command) in [("start", 10), ("stop", 11), ("restart", 1)] {
            assert_one_command(
                &built,
                Who::Manager,
                "POST",
                &service_path(&segment, action),
                command,
                serde_json::json!({ "service_name": decoded }),
                what,
            )
            .await;
        }
    }
    // the answers that were there before stay as they were: an unknown action is the 400
    // 0x00030020 and the agent's own service is the 403 0x0003001F
    let agent = built.agent.as_ref().unwrap();
    let mark = agent.mark();
    for (path, status, code) in [
        (
            service_path("nginx.service", "reload"),
            StatusCode::BAD_REQUEST,
            "0x00030020",
        ),
        (
            service_path("vezha-agent.service", "stop"),
            StatusCode::FORBIDDEN,
            "0x0003001F",
        ),
        (
            container_path("c0ffee0123", "kill"),
            StatusCode::BAD_REQUEST,
            "0x00030021",
        ),
    ] {
        let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (status, Some(code)),
            "{path}: {}",
            response.text()
        );
    }
    assert!(sent_since(agent, mark).is_empty());
}

/// `tail` values that are not a whole number from 0 to 10000, as they travel in the query.
const BAD_TAILS: &[(&str, &str)] = &[
    ("a command after a semicolon", "-1%3B%20all"),
    ("all", "all"),
    ("empty", ""),
    ("negative", "-1"),
    ("a plus sign", "%2B5"),
    ("a fraction", "1.5"),
    ("an exponent", "1e3"),
    ("hex", "0x10"),
    ("a leading space", "%205"),
    ("a trailing space", "5%20"),
    ("a trailing newline", "5%0A"),
    ("an injected parameter", "5%26follow%3Dtrue"),
    ("a path", "5%2F..%2F"),
    ("a non-ASCII digit", "%D9%A1"),
    ("one above the cap", "10001"),
    ("u32 max", "4294967295"),
    ("one above u32", "4294967296"),
    ("20 digits", "99999999999999999999"),
    ("a NUL", "5%00"),
];

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_logs_tail_must_be_a_whole_number_up_to_10000_and_anything_else_is_a_400() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    for (what, tail) in BAD_TAILS {
        assert_refused_400(
            &built,
            Who::Owner,
            "GET",
            &logs_path("c0ffee0123", &format!("?tail={tail}")),
            ERR_LOG_TAIL,
            MSG_LOG_TAIL,
            what,
        )
        .await;
    }
    // a repeated `tail`: the value the handler reads (the LAST) is the one judged and the one sent
    assert_refused_400(
        &built,
        Who::Owner,
        "GET",
        &logs_path("c0ffee0123", "?tail=5&tail=abc"),
        ERR_LOG_TAIL,
        MSG_LOG_TAIL,
        "the last of two",
    )
    .await;
    assert_one_command(
        &built,
        Who::Owner,
        "GET",
        &logs_path("c0ffee0123", "?tail=abc&tail=5"),
        LOGS_COMMAND,
        serde_json::json!({ "container_id": "c0ffee0123", "tail": "5" }),
        "the last of two",
    )
    .await;
    // absent keeps the default of 1000; the accepted values reach the agent as the plain number
    for (what, query, sent) in [
        ("absent", "", "1000"),
        ("another parameter only", "?follow=true", "1000"),
        ("zero", "?tail=0", "0"),
        ("one", "?tail=1", "1"),
        ("25", "?tail=25", "25"),
        ("leading zeros", "?tail=007", "7"),
        ("the cap", "?tail=10000", "10000"),
    ] {
        assert_one_command(
            &built,
            Who::Owner,
            "GET",
            &logs_path("c0ffee0123", query),
            LOGS_COMMAND,
            serde_json::json!({ "container_id": "c0ffee0123", "tail": sent }),
            what,
        )
        .await;
    }
    // the id is judged before `tail`: both wrong, the answer names the id
    assert_refused_400(
        &built,
        Who::Owner,
        "GET",
        &logs_path("web%2Fjson%3Fx%3D", "?tail=abc"),
        ERR_CONTAINER_ID,
        MSG_CONTAINER_ID,
        "id and tail",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_role_and_the_membership_are_decided_before_the_id_the_service_name_and_tail_are_checked()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let hostile_container = "web%2Farchive%3Fpath%3D%2Fetc%2Fhostname%26x%3D";
    let hostile_service = "nginx%3B%20rm%20-rf%20%2F";
    let mark = agent.mark();
    // control: a Viewer, an outsider, a blocked and a deleted account keep their 403, whatever
    // the id or the name; an anonymous caller keeps the 401
    let control = [
        container_path(hostile_container, "restart"),
        container_path("--privileged", "stop"),
        service_path(hostile_service, "restart"),
        service_path("--now", "stop"),
    ];
    for path in &control {
        for (who, code) in CONTROL_DENIED {
            let response = call(&built, Some(who), "POST", path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
        }
        let response = call(&built, None, "POST", path, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    // logs: a Viewer and a Manager (0x000B000C), an outsider, a blocked and a deleted account
    for path in [
        logs_path(hostile_container, ""),
        logs_path("--privileged", "?tail=5"),
        logs_path("c0ffee0123", "?tail=-1%3B%20all"),
        logs_path("c0ffee0123", "?tail=99999999999"),
    ] {
        for (who, code) in LOGS_DENIED {
            let response = call(&built, Some(who), "GET", &path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {path}: {}",
                response.text()
            );
        }
        let response = call(&built, None, "GET", &path, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    // an unknown server is a 404 for a caller who would be refused for the role
    for (method, path) in [
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/docker/containers/web%2Fjson%3Fx%3D/restart",
        ),
        (
            "POST",
            "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/services/nginx%3B%20rm/restart",
        ),
        (
            "GET",
            "/api/clusters/{cluster_id}/servers/11111111-1111-1111-1111-111111111111/docker/containers/web%2Fjson%3Fx%3D/logs?tail=x",
        ),
    ] {
        let response = call(&built, Some(Who::Viewer), method, path, None).await;
        assert_eq!(
            response.status,
            StatusCode::NOT_FOUND,
            "{path}: {}",
            response.text()
        );
    }
    // docker exec: the same, at the handshake (a Viewer 0x000B0009, an outsider 0x00030022)
    let addr = built.socket().await.addr();
    for segment in [hostile_container, "--privileged"] {
        for (who, code) in [(Who::Viewer, "0x000B0009"), (Who::Outsider, "0x00030022")] {
            let outcome = ws_connect(
                addr,
                &resolve(&built, &container_path(segment, "exec")),
                &auth(&built, who),
            )
            .await;
            let WsOutcome::Refused(response) = outcome else {
                panic!("{who:?} {segment}: the handshake was accepted");
            };
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::FORBIDDEN, Some(code)),
                "{who:?} {segment}: {}",
                response.text()
            );
        }
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused call reached the agent: {:?}",
        sent_since(agent, mark)
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn container_exec_refuses_a_bad_container_id_at_the_handshake_and_starts_a_good_one() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let addr = built.socket().await.addr();
    let mark = agent.mark();
    for (what, segment) in bad_container_ids() {
        let outcome = ws_connect(
            addr,
            &resolve(&built, &container_path(&segment, "exec")),
            &auth(&built, Who::Owner),
        )
        .await;
        let WsOutcome::Refused(response) = outcome else {
            panic!("{what}: the handshake was accepted");
        };
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::BAD_REQUEST, Some(ERR_CONTAINER_ID)),
            "{what}: {}",
            response.text()
        );
        assert_eq!(response.json()["error"], MSG_CONTAINER_ID, "{what}");
    }
    assert!(
        sent_since(agent, mark).is_empty(),
        "a refused handshake reached the agent: {:?}",
        sent_since(agent, mark)
    );
    // an id that is fine opens the session and the agent is told that id, unchanged
    for (what, id) in valid_container_ids() {
        let mark = agent.mark();
        let (mut ws, session) =
            open_tunnel(&built, Who::Owner, &container_path(&id, "exec"), 16).await;
        let params = agent_got(&built, "the exec start command", mark, |r| match r {
            Received::Command {
                command_type: 16,
                params,
                ..
            } => Some(params.clone()),
            _ => None,
        })
        .await;
        assert_eq!(
            params.get("container_id").map(String::as_str),
            Some(id.as_str()),
            "{what}"
        );
        assert_eq!(params.get("session_id"), Some(&session), "{what}");
        let stop_mark = agent.mark();
        ws.send_close(1000, "done").await;
        agent_got(&built, "the exec stop command", stop_mark, |r| match r {
            Received::Command {
                command_type: 17, ..
            } => Some(()),
            _ => None,
        })
        .await;
    }
}

/// VEZHA-140 QA: two acceptance bullets that the tests above leave open. (1) A refused id, name or
/// tail writes NO audit row (the id check comes before the audit write of every route, the
/// handshake refusal before the open row of the exec session): the count of `audit_log` is the
/// same after every refusal. (2) The routes forward nothing but what they validate: an extra
/// query parameter naming `container_id`, `service_name`, `tail`, `image` or `command` is not
/// copied into the command, and image prune takes no parameter at all.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_refusal_writes_no_audit_row_and_the_routes_forward_nothing_they_do_not_validate() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let addr = built.socket().await.addr();
    let rows = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    for (what, segment) in bad_container_ids() {
        for (who, method, path) in [
            (Who::Manager, "POST", container_path(&segment, "restart")),
            (Who::Owner, "POST", container_path(&segment, "stop")),
            (Who::Admin, "GET", logs_path(&segment, "?tail=5")),
        ] {
            assert_refused_400(
                &built,
                who,
                method,
                &path,
                ERR_CONTAINER_ID,
                MSG_CONTAINER_ID,
                what,
            )
            .await;
        }
        let outcome = ws_connect(
            addr,
            &resolve(&built, &container_path(&segment, "exec")),
            &auth(&built, Who::Owner),
        )
        .await;
        assert!(matches!(outcome, WsOutcome::Refused(_)), "{what}");
    }
    for (what, segment) in bad_service_names() {
        assert_refused_400(
            &built,
            Who::Owner,
            "POST",
            &service_path(&segment, "restart"),
            ERR_SERVICE_NAME,
            MSG_SERVICE_NAME,
            what,
        )
        .await;
    }
    for (what, tail) in BAD_TAILS {
        assert_refused_400(
            &built,
            Who::Owner,
            "GET",
            &logs_path("c0ffee0123", &format!("?tail={tail}")),
            ERR_LOG_TAIL,
            MSG_LOG_TAIL,
            what,
        )
        .await;
    }
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        rows,
        "a refused call wrote an audit row"
    );

    // nothing but the validated values is forwarded
    // (no second `tail`: the last one wins and is judged, see the logs test above)
    let hostile =
        "container_id=evil&service_name=evil&image=nginx&command=id&all=true&filters=%7B%7D";
    assert_one_command(
        &built,
        Who::Manager,
        "POST",
        &format!("{}?{hostile}", container_path("c0ffee0123", "restart")),
        14,
        serde_json::json!({ "container_id": "c0ffee0123" }),
        "control with extra query parameters",
    )
    .await;
    assert_one_command(
        &built,
        Who::Manager,
        "POST",
        &format!("{}?{hostile}", service_path("nginx.service", "restart")),
        1,
        serde_json::json!({ "service_name": "nginx.service" }),
        "service control with extra query parameters",
    )
    .await;
    assert_one_command(
        &built,
        Who::Admin,
        "GET",
        &logs_path("c0ffee0123", &format!("?tail=7&{hostile}")),
        LOGS_COMMAND,
        serde_json::json!({ "container_id": "c0ffee0123", "tail": "7" }),
        "logs with extra query parameters",
    )
    .await;
    // image prune takes no parameter: a query is not copied into the command
    let agent_mark = agent.mark();
    let prune = format!("{PRUNE}?{hostile}");
    let response = call(&built, Some(Who::Manager), "POST", &prune, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let sent = sent_since(agent, agent_mark);
    let [
        Received::Command {
            command_type: 18,
            params,
            ..
        },
    ] = sent.as_slice()
    else {
        panic!("prune: expected exactly one command 18, got {sent:?}");
    };
    assert!(params.is_empty(), "prune forwarded {params:?}");
}

/// VEZHA-140 QA: ALL 256 byte values, written percent-encoded in the middle of a container id and of
/// a service name, over HTTP. A byte the charset allows reaches the agent unchanged as the one
/// command; every other byte (including the 128 that are not UTF-8 on their own, which the router or
/// the validator refuses) is a 4xx, and the agent is sent nothing.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn every_byte_value_inside_an_id_and_a_service_name_is_judged_over_http() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let agent = built.agent.as_ref().unwrap();
    let mut reached = 0;
    for byte in 0u8..=255 {
        let segment = format!("a%{byte:02X}b");
        let c = byte as char;
        let id_ok = byte < 128 && (c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        let svc_ok = byte < 128
            && (c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '\\' | '-'));
        for (path, ok, command, key) in [
            (
                container_path(&segment, "restart"),
                id_ok,
                14,
                "container_id",
            ),
            (service_path(&segment, "restart"), svc_ok, 1, "service_name"),
        ] {
            let mark = agent.mark();
            let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
            let sent = sent_since(agent, mark);
            if ok {
                reached += 1;
                if command == 1 {
                    // VEZHA-198: an accepted service name is answered with the fixed 501 and the
                    // agent is sent nothing (the name passed the charset check: not a 400)
                    assert_eq!(
                        response.status,
                        StatusCode::NOT_IMPLEMENTED,
                        "{byte:#04x} {path}: {}",
                        response.text()
                    );
                    assert!(sent.is_empty(), "{byte:#04x} {path}: {sent:?}");
                    continue;
                }
                assert_eq!(response.status, StatusCode::OK, "{byte:#04x} {path}");
                let [
                    Received::Command {
                        command_type,
                        params,
                        ..
                    },
                ] = sent.as_slice()
                else {
                    panic!("{byte:#04x} {path}: expected one command, got {sent:?}");
                };
                assert_eq!(*command_type, command, "{byte:#04x}");
                assert_eq!(
                    params.get(key).map(String::as_str),
                    Some(format!("a{c}b").as_str()),
                    "{byte:#04x} {path}"
                );
            } else {
                assert!(
                    response.status.is_client_error(),
                    "{byte:#04x} {path}: {} {}",
                    response.status,
                    response.text()
                );
                assert!(
                    sent.is_empty(),
                    "{byte:#04x} {path}: reached the agent: {sent:?}"
                );
            }
        }
    }
    // 62 alphanumerics and `_ . -` for the id (65); the same and `: @ \` for the service name (68)
    assert_eq!(reached, 65 + 68);
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_bad_id_name_or_tail_is_refused_before_anything_is_published_to_an_agent_on_another_node()
{
    let dirs = TestDirs::create();
    let built = build_database_app(
        &SUITE,
        Env::Nats(super::characterization::AgentReply::Json),
        &dirs,
    )
    .await;
    let nats = built.nats.as_ref().unwrap();
    let published = || nats.published_on("vezha.").len();
    let before = published();
    for (what, segment) in bad_container_ids() {
        for (who, method, path) in [
            (Who::Owner, "POST", container_path(&segment, "restart")),
            (Who::Admin, "GET", logs_path(&segment, "")),
        ] {
            let response = call(&built, Some(who), method, &path, None).await;
            assert_eq!(
                (response.status, code_of(&response).as_deref()),
                (StatusCode::BAD_REQUEST, Some(ERR_CONTAINER_ID)),
                "{what}: {path}: {}",
                response.text()
            );
        }
        let outcome = ws_connect(
            built.socket().await.addr(),
            &resolve(&built, &container_path(&segment, "exec")),
            &auth(&built, Who::Owner),
        )
        .await;
        let WsOutcome::Refused(response) = outcome else {
            panic!("{what}: the exec handshake was accepted");
        };
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{what}");
    }
    for (what, segment) in bad_service_names() {
        let response = call(
            &built,
            Some(Who::Owner),
            "POST",
            &service_path(&segment, "restart"),
            None,
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::BAD_REQUEST, Some(ERR_SERVICE_NAME)),
            "{what}: {}",
            response.text()
        );
    }
    for (what, tail) in BAD_TAILS {
        let response = call(
            &built,
            Some(Who::Owner),
            "GET",
            &logs_path("c0ffee0123", &format!("?tail={tail}")),
            None,
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::BAD_REQUEST, Some(ERR_LOG_TAIL)),
            "{what}: {}",
            response.text()
        );
    }
    assert_eq!(published(), before, "a refused call was relayed over NATS");
    // a good id still rides NATS, with the id unchanged
    let id = "0123456789abcdef".repeat(4);
    let response = call(
        &built,
        Some(Who::Owner),
        "POST",
        &container_path(&id, "restart"),
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let relayed = nats.published_on("vezha.cmd.");
    assert_eq!(relayed.len(), 1);
    assert_eq!(
        relayed[0].json(),
        serde_json::json!({"command_type": 14, "params": {"container_id": id}})
    );
    let (mut ws, _session, start) = open_nats_tunnel(
        &built,
        &container_path("my-app_1.web", "exec"),
        "start-docker-exec",
    )
    .await;
    assert_eq!(start.payload, b"my-app_1.web".to_vec());
    ws.send_close(1000, "done").await;
}

/// Whether a tunnel socket is still open: false as soon as its end is read (a close frame, the end of
/// the stream, an error), true when nothing ends it within 40 ms (the callers wait long enough for
/// the end of a closed socket to be queued: it is a local socket).
async fn socket_is_open(ws: &mut WsClient) -> bool {
    loop {
        match ws.next_event(Duration::from_millis(40)).await {
            None => return true,
            Some(WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_)) => return false,
            Some(_) => {}
        }
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn terminals_opened_every_few_milliseconds_while_the_old_stream_ends_are_never_left_dead() {
    // VEZHA-199 QA. Rounds of: the old stream is current; terminals are opened every 5-20 ms;
    // in the middle the agent reconnects (the new stream replaces the old one) and the old
    // stream is cut a few openings later. A terminal whose start command went to the NEW
    // stream must stay open at the end (an old sweep must not close it), and a terminal that
    // is open at the end must be one the new stream started (nothing is left open and dead
    // on the old generation). `VEZHA_QA_ROUNDS` sets the number of rounds (default 40).
    let rounds: usize = std::env::var("VEZHA_QA_ROUNDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(40);
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let server = built.fixture.as_ref().unwrap().id("server_id");
    let hub = built.app.state.agent_hub.clone();
    // (the agent of `agent_app` is replaced by `old_agent`, which evicts it: its cleanup runs by
    // itself, VEZHA-175. The flap breaker allows three evictions a minute per server, so most
    // rounds below are replacements that do NOT evict: the old stream is then cut by the test,
    // as before VEZHA-175; either way exactly one cleanup runs per round)
    let cleanups = hub.stream_cleanups();
    let mut old_agent = fake_agent::FakeAgent::connect(
        built.ingress.as_ref().unwrap(),
        server,
        AgentScript::Obliging,
    )
    .await;
    wait_hub_routes_to(&hub, server, &old_agent).await;
    wait_for_stream_cleanups(&hub, cleanups + 1).await;
    let addr = built.socket().await.addr();
    let mut rng: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move |below: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % below
    };
    let (mut opened, mut still_open, mut wrongly_closed, mut dead) =
        (0usize, 0usize, 0usize, 0usize);
    // how long the end of a round took to settle (the slowest round), and in how many rounds the
    // first observation did not agree yet (VEZHA-228: evidence that the end of a round is a
    // moment that comes, not a state that is there at once)
    let (mut slowest_settle, mut late_rounds) = (Duration::ZERO, 0usize);
    // VEZHA-247: every late arrival of every round: what arrived after the first observation of
    // the end of its round (the kind, and the time since the cleanup of the old stream was
    // observed). The distribution is printed at the end.
    let mut late_arrivals: Vec<(&'static str, Duration)> = Vec::new();
    for round in 0..rounds {
        let cleanups = hub.stream_cleanups();
        let reconnect_at = 1 + next(4) as usize;
        let cut_at = reconnect_at + next(4) as usize;
        let mut new_agent: Option<fake_agent::FakeAgent> = None;
        let mut sockets: Vec<WsClient> = Vec::new();
        for step in 0..cut_at + 4 {
            let WsOutcome::Open(ws, _) = ws_connect(
                addr,
                &resolve(&built, TERMINAL_PATH),
                &auth(&built, Who::Owner),
            )
            .await
            else {
                panic!("round {round}: the terminal handshake was refused");
            };
            sockets.push(*ws);
            if step == reconnect_at {
                new_agent = Some(
                    fake_agent::FakeAgent::connect(
                        built.ingress.as_ref().unwrap(),
                        server,
                        AgentScript::Obliging,
                    )
                    .await,
                );
            }
            if step == cut_at {
                old_agent.disconnect();
            }
            tokio::time::sleep(Duration::from_millis(5 + next(15))).await;
        }
        let new_agent = new_agent.expect("the new agent");
        wait_hub_routes_to(&hub, server, &new_agent).await;
        wait_for_stream_cleanups(&hub, cleanups + 1).await;
        // The one thing the hub guarantees at THIS moment, whatever the speed of the host
        // (VEZHA-228 QA): the sweeps are not timers, they run inside `register` and inside
        // the cleanup of the ended stream, and the cleanup has just been observed, so no tunnel
        // recorded with the old generation is left in the registry. What is in it now was
        // recorded with the new generation, and each of those tunnels gets its start command on
        // the new stream (a little later, from its relay task). So the registry cannot hold
        // more tunnels now than the new stream is told to start in the end: a sweep that is
        // late (a timer, a retry, an old-stream notice that must be noticed first) leaves
        // old-generation tunnels here, which are never started on the new stream, and this is
        // checked below against the settled number, with no timing involved.
        let tunnels_at_the_end = hub.tunnel_count().await;
        // The round has ended, but the relay task of each terminal is still running on its own:
        // it registers its tunnel, sends the start command, or ends when the hub closed its
        // tunnel, and on a host that is slow that takes as long as it takes (VEZHA-228: a fixed
        // 150 ms was not enough under load, and a socket whose relay had not yet started looked
        // open and unregistered). So the end state is awaited, not assumed: the round is
        // observed again and again until the hub's tunnels, the sockets that are still open and
        // the shells the NEW stream was told to start agree (one shell per open terminal, none
        // for a terminal that is closed) on two observations in a row, or for at most 30 s. A
        // state that does not settle (a tunnel left in the hub with its socket gone, a socket
        // left open on a stream that ended, a terminal open that the new stream never started,
        // a terminal closed although the new stream started its shell, a shell started twice)
        // is what the assertions below report, from the last observation. The 30 s only bounds
        // the scheduling of the relay tasks of a starved host: the hub's own part (the sweeps) is
        // pinned without any time by the registry size taken above.
        let mut gone = vec![false; sockets.len()];
        let mut agreed = 0;
        let observing_since = Instant::now();
        let observe_until = observing_since + Duration::from_secs(30);
        let mut first_observation_agreed = true;
        // VEZHA-247: what is late is named: a tunnel by its session id and generation, a socket by
        // its index in the round, each with the time since the old stream's cleanup was observed
        // (the observation that first saw it, so the time is an upper bound by one observation)
        let mut observation = 0usize;
        let mut hub_first: std::collections::HashMap<String, Duration> =
            std::collections::HashMap::new();
        let mut started_first: std::collections::HashMap<String, Duration> =
            std::collections::HashMap::new();
        let mut gone_at: Vec<Option<Duration>> = vec![None; sockets.len()];
        let (open_now, started_new, tunnels, diagnostic) = loop {
            let checks = sockets
                .iter_mut()
                .zip(gone.iter_mut())
                .map(|(ws, gone)| async move {
                    if !*gone && !socket_is_open(ws).await {
                        *gone = true;
                    }
                });
            futures_util::future::join_all(checks).await;
            let seen_at = observing_since.elapsed();
            for (index, (gone, at)) in gone.iter().zip(gone_at.iter_mut()).enumerate() {
                if *gone && at.is_none() {
                    *at = Some(seen_at);
                    if observation > 0 {
                        eprintln!(
                            "VEZHA-247 late: round {round} socket #{index} closed +{seen_at:?}"
                        );
                        late_arrivals.push(("socket closed", seen_at));
                    }
                }
            }
            let open_now = gone.iter().filter(|gone| !**gone).count();
            // the terminals whose shell the NEW stream was told to start (by session id)
            let started_sessions: Vec<String> = new_agent
                .received_since(0)
                .into_iter()
                .filter_map(|r| match r {
                    Received::Command {
                        command_type: 8,
                        params,
                        ..
                    } => Some(params.get("session_id").cloned().unwrap_or_default()),
                    _ => None,
                })
                .collect();
            let started_new = started_sessions.len();
            let hub_sessions = hub.tunnel_sessions().await;
            let tunnels = hub_sessions.len();
            let seen_at = observing_since.elapsed();
            for session in &started_sessions {
                if !started_first.contains_key(session) {
                    started_first.insert(session.clone(), seen_at);
                    if observation > 0 {
                        eprintln!(
                            "VEZHA-247 late: round {round} start of {session} on the new stream +{seen_at:?}"
                        );
                        late_arrivals.push(("start command on the new stream", seen_at));
                    }
                }
            }
            for (session, generation) in &hub_sessions {
                if !hub_first.contains_key(session) {
                    hub_first.insert(session.clone(), seen_at);
                    if observation > 0 {
                        eprintln!(
                            "VEZHA-247 late: round {round} tunnel {session} (generation {generation}) in the hub +{seen_at:?}"
                        );
                        late_arrivals.push(("tunnel first seen in the hub", seen_at));
                    }
                }
            }
            observation += 1;
            if tunnels == open_now && open_now == started_new {
                agreed += 1;
            } else {
                agreed = 0;
                first_observation_agreed = false;
            }
            if agreed >= 2 || Instant::now() >= observe_until {
                // what the last observation saw, by name, for the messages below
                let started: std::collections::HashSet<&String> = started_sessions.iter().collect();
                let held: std::collections::HashSet<&String> =
                    hub_sessions.iter().map(|(session, _)| session).collect();
                let diagnostic = format!(
                    " [{observation} observations over {:?}; hub tunnels never started (session, generation): {:?}; started but not in the hub: {:?}]",
                    observing_since.elapsed(),
                    hub_sessions
                        .iter()
                        .filter(|(session, _)| !started.contains(session))
                        .collect::<Vec<_>>(),
                    started_sessions
                        .iter()
                        .filter(|session| !held.contains(session))
                        .collect::<Vec<_>>(),
                );
                break (open_now, started_new, tunnels, diagnostic);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        slowest_settle = slowest_settle.max(observing_since.elapsed());
        late_rounds += usize::from(!first_observation_agreed);
        opened += sockets.len();
        still_open += open_now;
        if open_now > started_new {
            dead += open_now - started_new;
        }
        if started_new > open_now {
            wrongly_closed += started_new - open_now;
        }
        assert_eq!(
            tunnels, open_now,
            "round {round}: the hub's tunnels and the open sockets differ{diagnostic}"
        );
        assert!(
            open_now <= started_new,
            "round {round}: {} terminal(s) are open that the new stream never started (left dead on the old generation){diagnostic}",
            open_now - started_new
        );
        // the other half of the guarantee in the header: a terminal whose start command went to
        // the NEW stream stays open (an old sweep must not close it), and its shell is started
        // once (VEZHA-228 QA: this was only counted, so an old stream's sweep that also closed the
        // tunnels of the new generation, or a start command sent twice, passed)
        assert!(
            started_new <= open_now,
            "round {round}: {} start command(s) of the NEW stream have no open terminal (a terminal closed although the new stream started its shell, or a shell started twice){diagnostic}",
            started_new - open_now
        );
        assert!(
            tunnels_at_the_end <= started_new,
            "round {round}: the hub held {tunnels_at_the_end} tunnels when the old stream's cleanup had run, but the new stream was told to start {started_new}: tunnels of the old generation outlived the sweeps"
        );
        // the next round: close what is open (the stop reaches the new stream), the new stream becomes the old one
        for ws in sockets.iter_mut() {
            ws.send_close(1000, "done").await;
        }
        within("the tunnels to go", STEP, async {
            while hub.tunnel_count().await > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        old_agent = new_agent;
    }
    // VEZHA-247: the distribution of the late arrivals (what the fixed 150 ms of VEZHA-199 could
    // not have seen), in milliseconds since the old stream's cleanup was observed
    let mut late_ms: Vec<u128> = late_arrivals.iter().map(|(_, at)| at.as_millis()).collect();
    late_ms.sort_unstable();
    let percentile = |p: usize| {
        late_ms
            .get((late_ms.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };
    eprintln!(
        "VEZHA-247 late arrivals: {} in {rounds} rounds (ms after the old stream's cleanup: p50 {}, p90 {}, p99 {}, max {})",
        late_ms.len(),
        percentile(50),
        percentile(90),
        percentile(99),
        late_ms.last().copied().unwrap_or(0)
    );
    eprintln!(
        "VEZHA-199 QA race: {rounds} rounds, {opened} terminals opened, {still_open} open at the end, \
         {wrongly_closed} closed although the NEW stream started their shell, {dead} open and dead; \
         the end of a round was not yet settled at the first observation in {late_rounds} rounds, \
         the slowest round took {slowest_settle:?} to settle"
    );
    // the second number is the start-command race of `register_tunnel_guarded` (the generation is
    // read at registration, the command goes to whichever stream is current at that moment); both
    // are zero since the start command goes through `fire_command_on_tunnel` (VEZHA-199 TL), and
    // each round asserts it, this repeats it for the totals
    assert_eq!(dead, 0);
    assert_eq!(wrongly_closed, 0);
}

// ---- VEZHA-218 QA: the real router behind a database that drops packets -----

/// Waits (real time) until `condition` holds.
async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    within(what, STEP, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Nothing ended the socket within a short real wait: only data frames (the dashboard pushes
/// a snapshot every 3 s of stream time) or silence.
async fn ws_is_still_open(ws: &mut WsClient) -> bool {
    while let Some(event) = ws.next_event(Duration::from_millis(100)).await {
        if matches!(
            event,
            WsEvent::Close(_) | WsEvent::Ended | WsEvent::Error(_)
        ) {
            return false;
        }
    }
    true
}

/// A GET whose answer is waited for WITHOUT a deadline (`http_request` panics after 10 s of real
/// time, which is what a request that is meant to stay stuck would hit): the status line.
async fn get_status_line(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(String, String)],
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    socket.write_all(request.as_bytes()).await.expect("send");
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.expect("read");
    String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

/// The clock jumps by `by` without waiting (paused for the jump only; the I/O is real).
async fn jump(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

/// The session tick of every kind of long-lived browser session, through the REAL router and
/// real sockets, with the business pool behind a network that drops every packet (VEZHA-218):
/// a removed cluster Admin's terminal WebSocket, a blocked member's live-telemetry SSE stream
/// and a blocked platform admin's dashboard WebSocket (the dashboard loop itself is stuck on
/// the dead connection, which is the holder that must not keep the replacement waiting).
/// Production bounds on a paused clock: the first tick after the drop gives up at its bound
/// and keeps all three; the first tick after the network is back asks on a new connection and
/// ends all three; an ordinary request that was stuck on the dead connection stays stuck (the
/// socket is dead for good) and one made after the heal is answered by the replacement.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_blackhole_cannot_hold_the_real_sessions_of_removed_users_past_the_first_tick_that_can_ask()
 {
    let dirs = TestDirs::create();
    let (built, endpoint) = super::characterization::build_database_app_behind_faults(
        &SUITE,
        Env::Agent(AgentScript::Obliging),
        &dirs,
    )
    .await;
    // VEZHA-29 S-RAW-7: the agent's refresh used to put a statement on the in-tree pool's connection while the network was down and tell the
    // pool, which closed the swallowed connection; the refresh is the agent runtime's now (a pool of its own), nothing tells the in-tree
    // pool, and the close row of the terminal (`write_audit_log_on_pool`) met the swallowed connection idle for less than the 5 s of
    // REAL time that make the pool verify it. The test asks the pool to verify every connection it hands out (what 5 s of idleness do).
    built
        .app
        .state
        .business_db
        .clone()
        .with_verification(Duration::ZERO, Duration::from_secs(1));
    let (mut terminal, _session) = open_tunnel(&built, Who::ClusterAdmin, TERMINAL_PATH, 8).await;
    let mut stream = open_sse(&built, Who::Viewer, LIVE).await;
    assert_eq!(
        data_json(&stream.expect_event("the first event", STEP).await)["seq"],
        7
    );
    let addr = built.socket().await.addr();
    let WsOutcome::Open(mut dashboard, _) =
        ws_connect(addr, DASHBOARD, &auth(&built, Who::Admin)).await
    else {
        panic!("the dashboard refused a platform admin");
    };
    dashboard.expect_data("the first snapshot", STEP).await;

    // all three are revoked, and then the network drops every packet to the database
    let fixture = built.fixture.as_ref().unwrap();
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "blackhole-revoke")
        .await
        .expect("connect");
    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&fixture.id("admin_user_id")],
        )
        .await
        .expect("remove the cluster admin");
    client
        .execute(
            "UPDATE app_users SET blocked_at = NOW() WHERE id = ANY($1)",
            &[&vec![
                fixture.id("user_id"),
                fixture.id("platform_admin_user_id"),
            ]],
        )
        .await
        .expect("block the member and the platform admin");
    endpoint.blackhole();
    // (VEZHA-29 S-RAW-12: the ordinary request of this test is one that holds a connection of the IN-TREE pool, as the channel list did
    // before it moved to the adapter's pool: `GET /api/alert-rules` is still on the in-tree pool (S-RAW-4 moves it: then this probe
    // needs another route that is)
    let stuck_before = tokio::spawn({
        let headers = auth(&built, Who::Owner);
        async move { get_status_line(addr, "/api/alert-rules", &headers).await }
    });

    // tick 1: its statements go into the hole and wait ... then the bound runs out
    let_the_watchdog_run().await;
    eventually("a tick's statement to be swallowed", || {
        endpoint.swallowed() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        ws_is_still_open(&mut terminal).await,
        "a tick that waits ends nothing"
    );
    jump(Duration::from_secs(11)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // VEZHA-29 S-RAW-9: the DASHBOARD's own loop is no longer stuck on the dead connection: its snapshot reads the database through the
    // port's directory pool, which gives up at its acquire bound (`DIRECTORY_ACQUIRE_TIMEOUT`, 3 s; the clock was jumped past it), and a
    // failing snapshot ends the socket (the path of the comment of `build_admin_dashboard_snapshot`: it is the SNAPSHOT that failed, not
    // the session tick that decided). So the dashboard socket may be gone here; what the tick must not do, ends nothing: the terminal and
    // the stream stay. The dashboard is ended at the latest by the tick after the heal, asserted below as before.
    assert!(
        ws_is_still_open(&mut terminal).await && sse_is_still_open(&mut stream).await,
        "a tick nobody answers keeps every session"
    );
    let _dashboard_may_have_ended_by_its_own_snapshot = ws_is_still_open(&mut dashboard).await;
    // VEZHA-29 S-RAW-9b (F-8 of the S-RAW-9 QA): the property of VEZHA-218 for the DASHBOARD is not that its socket stays open (its own
    // snapshot may end it, above) but that THE TICK keeps it when nothing answers: the platform admin's re-check, asked in the hole with a
    // short bound, is "no answer, keep". A tick that ended the dashboard on a timeout (the verdict `End` in the arm of the bound that ran
    // out) is RED here, and was green in every black-hole test before this assertion existed.
    let tick = crate::http::ws_session::session_tick_outcome_within(
        &built.app.state,
        fixture.id("platform_admin_user_id"),
        &crate::http::ws_session::SessionRecheck::PlatformAdmin,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(
        (tick.verdict, tick.answered),
        (crate::http::ws_session::SessionVerdict::Keep, false),
        "the dashboard's tick in the hole is unanswered and keeps the session: {tick:?}"
    );

    // the network is back: the next tick asks on a new connection and ends all three
    endpoint.restore();
    let_the_watchdog_run().await;
    let end = terminal
        .expect_end(
            "the removed admin's terminal to end at the first tick that can ask",
            STEP,
        )
        .await;
    assert!(matches!(end, WsEvent::Ended | WsEvent::Error(_)), "{end:?}");
    let end = dashboard
        .expect_end("the blocked platform admin's dashboard to end", STEP)
        .await;
    assert!(matches!(end, WsEvent::Ended | WsEvent::Error(_)), "{end:?}");
    stream.read_to_end(STEP, 8).await;
    assert!(stream.ended(), "the blocked member's stream must end");

    // an ordinary request made now is answered on the replacement connection; the one that
    // was stuck on the dead connection is still stuck (nothing can answer it)
    let answered = http_request(
        addr,
        "GET",
        "/api/alert-rules",
        &auth(&built, Who::Owner),
        &[],
    )
    .await;
    assert_eq!(answered.status, StatusCode::OK);
    // VEZHA-33 S1 (flipped on purpose, architect handoff comment 180b74d4, step (f) and 2.1): with
    // the one shared connection the request was stuck on it for good. In the pool it holds a
    // connection of its own only when it found one idle; when it found none it waits for a
    // connection to be MADE into the hole, and the pool ends that wait at its acquire bound
    // (`DB_POOL_ACQUIRE_TIMEOUT`, the 60 s of a test process, which the jumps of this test's clock
    // have passed) with its own 503. What must never happen is the answer the replacement gives:
    // a 200 for a request whose connection is dead.
    if stuck_before.is_finished() {
        let line = stuck_before.await.expect("the request task");
        assert!(
            line.contains(" 503"),
            "a request that could not get a connection ends with the pool's 503, never a 200: {line}"
        );
    } else {
        stuck_before.abort();
    }
}

/// A statement that is IN FLIGHT on the shared connection when the tick gives up (a long
/// statement of an ordinary request: here a lock held by another session on a table that request
/// reads, so the connection is alive and healthy, only busy): every statement behind it on the
/// pipelined connection waits too, the tick's included. The tick gives up at its bound and keeps
/// the session, the connection is condemned and replaced, the NEXT tick ends the revoked session
/// on the new connection while the lock is still held, and the request that was in flight is NOT
/// cancelled by the replacement: it completes on its own connection once the lock is released.
/// (VEZHA-33 S1: with the pool the first tick is not queued behind that statement at all; the
/// session ends at the first tick, see the flipped assertion below.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn db_a_statement_in_flight_does_not_keep_a_revoked_session_past_the_second_tick_and_is_not_cancelled()
 {
    let dirs = TestDirs::create();
    let (built, _endpoint) = super::characterization::build_database_app_behind_faults(
        &SUITE,
        Env::Agent(AgentScript::Obliging),
        &dirs,
    )
    .await;
    let (mut terminal, _session) = open_tunnel(&built, Who::ClusterAdmin, TERMINAL_PATH, 8).await;
    let addr = built.socket().await.addr();
    let fixture = built.fixture.as_ref().unwrap();
    let client = connect_postgres(built.app.db.as_ref().unwrap().url(), "in-flight")
        .await
        .expect("connect");
    client
        .execute(
            "DELETE FROM cluster_members WHERE user_id = $1",
            &[&fixture.id("admin_user_id")],
        )
        .await
        .expect("remove the cluster admin");

    // another session holds a lock; an ordinary request is blocked on it, in flight on the
    // pool's one connection
    client
        .batch_execute("BEGIN; LOCK TABLE notification_channels IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("take the lock");
    let request = tokio::spawn({
        let headers = auth(&built, Who::Owner);
        async move { get_status_line(addr, "/api/notifications/channels", &headers).await }
    });
    let observer = connect_postgres(built.app.db.as_ref().unwrap().url(), "in-flight-observer")
        .await
        .expect("connect");
    within("the request to wait for the lock", STEP, async {
        loop {
            let waiting = observer
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND query LIKE '%notification_channels%'",
                    &[],
                )
                .await
                .expect("pg_stat_activity");
            if waiting.get::<_, i64>(0) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // VEZHA-33 S1 (flipped on purpose, architect handoff comment 180b74d4, 2.1 and 2.5): the request
    // blocked on the lock holds a connection of its own, and the tick asks on another one: it is
    // not queued behind that statement, as it was on the one pipelined connection (where tick 1
    // gave up at its bound, the connection was condemned and tick 2 ended the session). The
    // revoked session now ends at the FIRST tick, while the lock is still held; the request in
    // flight is not touched either way (checked below).
    let_the_watchdog_run().await;
    let end = terminal
        .expect_end(
            "the removed admin's terminal to end at the first tick",
            STEP,
        )
        .await;
    assert!(matches!(end, WsEvent::Ended | WsEvent::Error(_)), "{end:?}");
    assert!(
        !request.is_finished(),
        "the request in flight is still waiting for its lock"
    );

    // the lock is released: the request completes on the connection it was on
    client.batch_execute("ROLLBACK").await.expect("release");
    let status = within("the request to complete", STEP, request)
        .await
        .expect("the request task");
    assert!(status.contains(" 200 "), "{status}");
}

// ---- VEZHA-217 QA: what the audit rows of the container actions must not do ----------------------

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_rows_of_container_actions_carry_the_actor_and_the_trusted_address_never_a_forged_one()
 {
    use super::http_harness::TestRequest;
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    // The harness runs with ONE trusted proxy: the rightmost `X-Forwarded-For` entry is the one
    // the proxy appended, everything left of it is client-written and must never be recorded.
    let forged = "6.6.6.6, 10.77.1.1";
    let token = built
        .app
        .stub
        .mint(&token_spec(Who::ClusterAdmin, built.fixture.as_ref()));
    for (method, path) in [
        ("GET", CONTAINER_LOGS),
        ("POST", CONTAINER_RESTART),
        ("POST", PRUNE),
    ] {
        let request = TestRequest::new(method, &resolve(&built, path))
            .client_ip(forged)
            .bearer(&token);
        let response = built.app.fetch(request).await;
        assert_eq!(response.status, StatusCode::OK, "{path}");
    }
    // The two session kinds, with the same forged header on the handshake.
    let addr = built.socket().await.addr();
    for (path, start) in [(VNC, 3), (CONTAINER_EXEC, 16)] {
        let mut headers = auth(&built, Who::ClusterAdmin);
        headers.retain(|(name, _)| name != "x-forwarded-for");
        headers.push(("x-forwarded-for".to_string(), forged.to_string()));
        let agent = built.agent.as_ref().expect("a fake agent");
        let mark = agent.mark();
        let WsOutcome::Open(mut ws, _) = ws_connect(addr, &resolve(&built, path), &headers).await
        else {
            panic!("{path}: handshake refused");
        };
        agent.session_of(start, mark).await;
        ws.send_close(1000, "bye").await;
    }
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action IN ('VncClose', 'DockerExecClose')",
        "2",
    )
    .await;
    // 3 calls + 4 session rows: all under the proxy's entry, all by the cluster admin.
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "7");
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE ip = '10.77.1.1' \
             AND actor_id = '{admin_user_id}' AND actor_type = 'User'"
        )
        .await,
        "7",
        "every row carries the trusted address and the caller"
    );
    assert_eq!(
        scalar(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE COALESCE(ip, '') LIKE '%6.6.6.6%'"
        )
        .await,
        "0"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_caller_the_gate_refuses_cannot_make_the_container_routes_write_audit_rows_however_often_it_tries()
 {
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    let seeded = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    let addr = built.socket().await.addr();
    let template =
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec";
    // Every refused kind of caller, repeatedly, on every audited route (HTTP and both tunnels):
    // the gate answers first, so the audit table never sees them.
    for _round in 0..5 {
        for (who, _) in LOGS_DENIED {
            let response = call(&built, Some(who), "GET", CONTAINER_LOGS, None).await;
            assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?} logs");
        }
        for (who, _) in CONTROL_DENIED {
            for path in [CONTAINER_RESTART, PRUNE] {
                let response = call(&built, Some(who), "POST", path, None).await;
                assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?} {path}");
            }
        }
        for who in [
            Who::Viewer,
            Who::Manager,
            Who::Outsider,
            Who::Blocked,
            Who::Deleted,
        ] {
            for path in [VNC, template] {
                let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, who)).await;
                assert!(
                    matches!(outcome, WsOutcome::Refused(_)),
                    "{who:?} {path}: the upgrade must be refused"
                );
            }
        }
        // no token at all
        for path in [VNC, template] {
            let outcome = ws_connect(addr, &resolve(&built, path), &[]).await;
            assert!(matches!(outcome, WsOutcome::Refused(_)), "anonymous {path}");
        }
        // An Admin who does not upgrade (a plain GET), or names a bad container id: refused
        // before any session exists.
        for path in [VNC, template] {
            let response = http_request(
                addr,
                "GET",
                &resolve(&built, path),
                &auth(&built, Who::Owner),
                b"",
            )
            .await;
            assert!(
                response.status.is_client_error(),
                "{path}: a plain GET is not a session: {}",
                response.status
            );
        }
        let bad = "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/web%20--privileged/exec";
        let outcome = ws_connect(addr, &resolve(&built, bad), &auth(&built, Who::Owner)).await;
        assert!(matches!(outcome, WsOutcome::Refused(_)), "bad container id");
    }
    // give a (wrongly) late close row time to appear, then count
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "0");
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        seeded,
        "the fixture rows only"
    );
    // the same object does write for an allowed caller (the zero is not a dead probe)
    let response = call(&built, Some(Who::Owner), "GET", CONTAINER_LOGS, None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "1");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn vnc_and_docker_exec_with_no_agent_to_reach_write_no_audit_row() {
    let dirs = TestDirs::create();
    let built = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let seeded = scalar(&built, "SELECT count(*)::text FROM audit_log").await;
    let addr = built.socket().await.addr();
    for path in [
        VNC,
        "/api/clusters/{cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec",
    ] {
        match ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Owner)).await {
            WsOutcome::Open(mut ws, _) => {
                let end = ws
                    .expect_end("the socket of an offline agent to end", STEP)
                    .await;
                assert!(
                    matches!(end, WsEvent::Ended | WsEvent::Error(_) | WsEvent::Close(_)),
                    "{path}: {end:?}"
                );
            }
            WsOutcome::Refused(_) => {}
        }
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        scalar(&built, "SELECT count(*)::text FROM audit_log").await,
        seeded,
        "the fixture rows only"
    );
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_table_does_not_stop_a_vnc_or_docker_exec_session_from_starting_relaying_or_ending()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    plant_failing_audit_table(&built).await;
    for (path, start, stop) in [(VNC, 3, 4), (CONTAINER_EXEC, 16, 17)] {
        let (mut ws, session) = open_tunnel(&built, Who::Owner, path, start).await;
        let mark = built.agent.as_ref().unwrap().mark();
        ws.send_binary(b"ping-through-a-broken-audit-table").await;
        let _ = agent_got(&built, "the bytes of the browser", mark, |r| match r {
            Received::TerminalData { data, .. } | Received::VncData { data, .. }
                if data.starts_with(b"ping-through") =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
        let stop_mark = built.agent.as_ref().unwrap().mark();
        ws.send_close(1000, "bye").await;
        assert_one_local_stop(&built, stop_mark, stop, &session).await;
    }
    repair_audit_table(&built).await;
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "0");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_longest_valid_container_id_is_recorded_whole_and_one_character_more_is_refused_without_a_row()
 {
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    let longest = "a".repeat(128);
    let path = format!(
        "/api/clusters/{{cluster_id}}/servers/{{server_id}}/docker/containers/{longest}/logs?tail=3"
    );
    let response = call(&built, Some(Who::Owner), "GET", &path, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        audit_metadata(&built, "ContainerLogsRead").await,
        vec![serde_json::json!({ "container_id": longest, "tail": 3 })]
    );
    let too_long = format!(
        "/api/clusters/{{cluster_id}}/servers/{{server_id}}/docker/containers/{}/logs",
        "a".repeat(129)
    );
    let response = call(&built, Some(Who::Owner), "GET", &too_long, None).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(scalar(&built, CONTAINER_AUDIT_ROWS).await, "1");
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audit_route_shows_only_the_allowed_container_actions_with_metadata_and_never_the_log_secret()
 {
    // The whole path a customer sees: callers of every role act through the real router and
    // sockets against a connected agent whose log line carries a secret, then an Admin reads the
    // audit log through its route.
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    let addr = built.socket().await.addr();
    // Viewer: refused everywhere.
    assert_eq!(
        call(&built, Some(Who::Viewer), "GET", CONTAINER_LOGS, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    for path in [CONTAINER_RESTART, PRUNE] {
        assert_eq!(
            call(&built, Some(Who::Viewer), "POST", path, None)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
    }
    // Manager: control and prune yes, logs and tunnels no.
    assert_eq!(
        call(&built, Some(Who::Manager), "GET", CONTAINER_LOGS, None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    for path in [CONTAINER_RESTART, PRUNE] {
        assert_eq!(
            call(&built, Some(Who::Manager), "POST", path, None)
                .await
                .status,
            StatusCode::OK
        );
    }
    for path in [VNC, CONTAINER_EXEC] {
        let outcome = ws_connect(addr, &resolve(&built, path), &auth(&built, Who::Manager)).await;
        assert!(matches!(outcome, WsOutcome::Refused(_)), "{path}");
    }
    // Cluster admin: logs (the secret IS returned to him), then a VNC and an exec session.
    let logs = call(&built, Some(Who::ClusterAdmin), "GET", CONTAINER_LOGS, None).await;
    assert_eq!(logs.status, StatusCode::OK);
    assert!(
        logs.text().contains("CANARY217"),
        "the allowed reader gets the log"
    );
    let (mut vnc, _) = open_tunnel(&built, Who::ClusterAdmin, VNC, 3).await;
    vnc.send_close(1000, "bye").await;
    let (mut exec, _) = open_tunnel(&built, Who::ClusterAdmin, CONTAINER_EXEC, 16).await;
    exec.send_binary(b"cat /secrets/CANARY217\n").await;
    exec.send_close(1000, "bye").await;
    wait_for_count(
        &built,
        "SELECT count(*)::text FROM audit_log WHERE action IN ('VncClose', 'DockerExecClose')",
        "2",
    )
    .await;
    // The audit route, as the Owner.
    let audit = call(
        &built,
        Some(Who::Owner),
        "GET",
        "/api/clusters/{cluster_id}/audit?page_size=200",
        None,
    )
    .await;
    assert_eq!(audit.status, StatusCode::OK, "{}", audit.text());
    let text = audit.text();
    eprintln!("AUDIT ROUTE OUTPUT (VEZHA-217 QA): {text}");
    for canary in ["hunter2", "CANARY217", "sk_live", "password=", "secrets"] {
        assert!(
            !text.contains(canary),
            "{canary} is in the audit route output"
        );
    }
    let body = audit.json();
    let items = body["items"].as_array().expect("items");
    let mut got: Vec<(String, String)> = items
        .iter()
        .filter(|row| {
            let action = row["action"].as_str().unwrap_or("");
            action.starts_with("Container")
                || action.starts_with("Docker")
                || action.starts_with("Vnc")
        })
        .map(|row| {
            (
                row["action"].as_str().unwrap().to_string(),
                row["metadata"].to_string(),
            )
        })
        .collect();
    got.sort();
    let want: Vec<(String, String)> = [
        (
            "ContainerLogsRead",
            r#"{"container_id":"c0ffee0123","tail":1000}"#,
        ),
        ("ContainerRestart", r#"{"container_id":"c0ffee0123"}"#),
        ("DockerExecClose", r#"{"container_id":"c0ffee0123"}"#),
        ("DockerExecOpen", r#"{"container_id":"c0ffee0123"}"#),
        ("DockerImagesPrune", "{}"),
        ("VncClose", "{}"),
        ("VncOpen", "{}"),
    ]
    .iter()
    .map(|(a, m)| (a.to_string(), m.to_string()))
    .collect();
    assert_eq!(got, want, "exactly the allowed actions, metadata only");
    // A Manager and a Viewer cannot read the audit log at all.
    for who in [Who::Viewer, Who::Manager] {
        let denied = call(
            &built,
            Some(who),
            "GET",
            "/api/clusters/{cluster_id}/audit",
            None,
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{who:?}");
    }
}

#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn tunnel_terminal_audit_rows_are_the_same_whichever_side_ends_the_session() {
    // VEZHA-147 QA, the differential the ticket asks for ("the audit row of a terminal session
    // records the end exactly as today"): four sessions of one agent, each with one typed line,
    // ended by the USER's close, by an exited frame WITH a payload, by an exited frame WITHOUT
    // one, and by the end of the agent's stream (the one ending the tip already closed at once).
    // Every session writes exactly one TerminalOpen, one TerminalCommand and one TerminalClose
    // row, and the rows of the four endings are identical but for their time (same actor,
    // resource and metadata).
    let (mut built, _dirs) = agent_app(AgentScript::Obliging).await;
    for ending in 1..=4usize {
        let (mut ws, session) = open_tunnel(&built, Who::Owner, TERMINAL_PATH, 8).await;
        ws.send_binary(b"whoami\r").await;
        wait_for_count(
            &built,
            "SELECT count(*)::text FROM audit_log WHERE action = 'TerminalCommand'",
            &ending.to_string(),
        )
        .await;
        match ending {
            1 => {
                ws.send_close(1000, "bye").await;
                let end = ws.expect_end("the server's side of the close", STEP).await;
                assert!(matches!(end, WsEvent::Ended | WsEvent::Error(_)), "{end:?}");
            }
            2 => {
                let agent = built.agent.as_ref().unwrap();
                agent.send_terminal(&session, b"last words\r\n", 4).await;
                assert_eq!(
                    expect_binary(&mut ws, "the payload").await,
                    b"last words\r\n".to_vec()
                );
                let end = ws
                    .expect_end("the close after the exited frame", STEP)
                    .await;
                assert!(matches!(end, WsEvent::Close(Some((1000, _)))), "{end:?}");
            }
            3 => {
                let agent = built.agent.as_ref().unwrap();
                agent.send_terminal(&session, b"", 4).await;
                let end = ws
                    .expect_end("the close after the exited frame", STEP)
                    .await;
                assert!(matches!(end, WsEvent::Close(Some((1000, _)))), "{end:?}");
            }
            _ => {
                built.agent.as_mut().unwrap().disconnect();
                let end = ws
                    .expect_end("the close after the stream's end", STEP)
                    .await;
                assert!(matches!(end, WsEvent::Close(Some((1000, _)))), "{end:?}");
            }
        }
        for action in ["TerminalOpen", "TerminalClose", "TerminalCommand"] {
            wait_for_count(
                &built,
                &format!("SELECT count(*)::text FROM audit_log WHERE action = '{action}'"),
                &ending.to_string(),
            )
            .await;
        }
    }
    // one row per session and kind, never a second Close for an ending that was seen twice
    for action in ["TerminalOpen", "TerminalClose"] {
        let distinct = scalar(
            &built,
            &format!(
                "SELECT count(DISTINCT (actor_id::text || '|' || resource_type || '|' || \
                 resource_id::text || '|' || coalesce(metadata::text, '')))::text \
                 FROM audit_log WHERE action = '{action}'"
            ),
        )
        .await;
        assert_eq!(
            distinct, "1",
            "{action}: the rows of the four endings differ"
        );
    }
}

// ---- VEZHA-142: the audit rows of the remote actions, service control included ------------------

/// The `audit_log` rows of the three service control actions.
const SERVICE_AUDIT_ROWS: &str = "SELECT count(*)::text FROM audit_log WHERE action IN \
     ('ServiceStart', 'ServiceStop', 'ServiceRestart')";

/// Every audit action the remote-action routes of this ticket write (VEZHA-142, VEZHA-217).
const REMOTE_ACTION_AUDIT_ROWS: &str = "SELECT count(*)::text FROM audit_log WHERE action IN \
     ('ServiceStart', 'ServiceStop', 'ServiceRestart', 'ContainerLogsRead', 'ContainerStart', \
      'ContainerStop', 'ContainerRestart', 'DockerImagesPrune', 'VncOpen', 'VncClose', \
      'DockerExecOpen', 'DockerExecClose')";

const UNKNOWN_SERVER: &str = "11111111-1111-1111-1111-111111111111";

/// One accepted service control per action leaves one row: the action of the route, the Server
/// resource, the server's own cluster, the caller, the client address and the service name as the
/// only metadata (never the agent's output).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn service_control_leaves_one_metadata_only_audit_row_each() {
    let (built, _dirs) = agent_app(AgentScript::Secret).await;
    for (n, (action, row, who)) in [
        ("start", "ServiceStart", Who::Manager),
        ("stop", "ServiceStop", Who::ClusterAdmin),
        ("restart", "ServiceRestart", Who::Owner),
    ]
    .into_iter()
    .enumerate()
    {
        let path = format!(
            "/api/clusters/{{cluster_id}}/servers/{{server_id}}/services/nginx.service/{action}"
        );
        // VEZHA-198: service control is not implemented by the agent, so the call is answered 501
        // at once and NO row is written (an action that never ran is not recorded); the audit
        // code stays behind `SERVICE_CONTROL_NOT_IMPLEMENTED` and is not reachable. When the flag
        // is lifted this test goes back to one metadata-only row per call (`git log` of this
        // test has the previous body).
        let _ = (n, row);
        let response = call(&built, Some(who), "POST", &path, None).await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::NOT_IMPLEMENTED, Some("0x00030030")),
            "{action}: {}",
            response.text()
        );
        assert_eq!(
            scalar(&built, SERVICE_AUDIT_ROWS).await,
            "0",
            "{action}: a 501 wrote a row"
        );
    }
    // what the agent answered (the secret log line of this script) is in no column of any row
    let everything = scalar(&built, ALL_AUDIT_TEXT).await;
    for canary in ["hunter2", "CANARY217", "sk_live", "password"] {
        assert!(!everything.contains(canary), "{canary}: {everything}");
    }
}

/// The no-row cases of service control: a denied caller, an unknown server, a path of another
/// cluster, the agent's own service, a refused name and action, an agent that refused
/// (`success: false`) and no agent at all write nothing; the same call against an answering agent
/// does (the zero is not a dead probe).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn service_control_writes_no_audit_row_for_a_refusal_an_unknown_server_or_an_agent_that_failed()
 {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let base = "/api/clusters/{cluster_id}/servers/{server_id}/services";
    for (who, _) in CONTROL_DENIED {
        let response = call(&built, Some(who), "POST", SERVICE_RESTART, None).await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{who:?}");
    }
    let response = call(&built, None, "POST", SERVICE_RESTART, None).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    let unknown = format!(
        "/api/clusters/{{cluster_id}}/servers/{UNKNOWN_SERVER}/services/nginx.service/restart"
    );
    let response = call(&built, Some(Who::Owner), "POST", &unknown, None).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    let other_cluster =
        "/api/clusters/{other_cluster_id}/servers/{server_id}/services/nginx.service/restart";
    let response = call(&built, Some(Who::Owner), "POST", other_cluster, None).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    for (path, status) in [
        (
            format!("{base}/vezha-agent.service/stop"),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("{base}/nginx%3B%20rm%20-rf%20%2F/restart"),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{base}/nginx.service/reload"),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(response.status, status, "{path}");
    }
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");

    // VEZHA-198: an agent that would refuse (`Failing`) and no agent at all are both answered with
    // the fixed 501 now (the agent is never asked), and neither writes a row
    let (failing, _d2) = agent_app(AgentScript::Failing).await;
    for action in ["start", "stop", "restart"] {
        let path = format!("{base}/nginx.service/{action}");
        let response = call(&failing, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED, "{action}");
    }
    assert_eq!(scalar(&failing, SERVICE_AUDIT_ROWS).await, "0");
    let dirs = TestDirs::create();
    let offline = build_database_app(&SUITE, Env::AgentOffline, &dirs).await;
    let response = call(&offline, Some(Who::Owner), "POST", SERVICE_RESTART, None).await;
    assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(scalar(&offline, SERVICE_AUDIT_ROWS).await, "0");

    // the same call against the answering agent: the 501, and still no row
    let response = call(&built, Some(Who::Owner), "POST", SERVICE_RESTART, None).await;
    assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");
}

/// The failed-audit rule of VEZHA-104 / 106 / 217 for service control: the insert fails, the call
/// does not (the failure is counted and logged by `write_audit_log_on_pool`), and nothing is
/// recorded while the table is broken.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_failing_audit_write_never_fails_service_control() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    plant_failing_audit_table(&built).await;
    for action in ["start", "stop", "restart"] {
        let path = format!(
            "/api/clusters/{{cluster_id}}/servers/{{server_id}}/services/nginx.service/{action}"
        );
        // VEZHA-198: the 501 is answered before any audit write, so a broken audit table is
        // never touched (when the flag is lifted: 200 with `success: true` again)
        let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(
            response.status,
            StatusCode::NOT_IMPLEMENTED,
            "{action}: {}",
            response.text()
        );
    }
    repair_audit_table(&built).await;
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");
    let response = call(&built, Some(Who::Owner), "POST", SERVICE_RESTART, None).await;
    assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");
}

/// A server that does not exist, or that the path names under another cluster, is refused by every
/// audited remote action before anything is sent: no row for the container control, the prune, the
/// log read, nor for a VNC or docker exec upgrade. (Service control: its own test above.)
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audited_remote_actions_write_no_audit_row_for_an_unknown_server() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let mark = built.agent.as_ref().unwrap().mark();
    let base = format!("/api/clusters/{{cluster_id}}/servers/{UNKNOWN_SERVER}");
    for (method, path) in [
        (
            "POST",
            format!("{base}/docker/containers/c0ffee0123/restart"),
        ),
        ("POST", format!("{base}/docker/images/prune")),
        ("GET", format!("{base}/docker/containers/c0ffee0123/logs")),
        (
            "POST",
            "/api/clusters/{other_cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/restart"
                .to_string(),
        ),
        (
            "POST",
            "/api/clusters/{other_cluster_id}/servers/{server_id}/docker/images/prune".to_string(),
        ),
    ] {
        let response = call(&built, Some(Who::Owner), method, &path, None).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
    }
    let addr = built.socket().await.addr();
    for path in [
        format!("{base}/vnc"),
        format!("{base}/docker/containers/c0ffee0123/exec"),
        "/api/clusters/{other_cluster_id}/servers/{server_id}/vnc".to_string(),
        "/api/clusters/{other_cluster_id}/servers/{server_id}/docker/containers/c0ffee0123/exec"
            .to_string(),
    ] {
        let outcome = ws_connect(addr, &resolve(&built, &path), &auth(&built, Who::Owner)).await;
        assert!(matches!(outcome, WsOutcome::Refused(_)), "{path}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(scalar(&built, REMOTE_ACTION_AUDIT_ROWS).await, "0");
    assert!(
        sent_since(built.agent.as_ref().unwrap(), mark).is_empty(),
        "an unknown server sent the agent something"
    );
    // the right server writes (the zero is not a dead probe)
    let response = call(&built, Some(Who::Owner), "POST", PRUNE, None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(scalar(&built, REMOTE_ACTION_AUDIT_ROWS).await, "1");
}

/// The 504 policy (VEZHA-142, owner note in TESTING.md): an agent that never answers makes the
/// call a 504 after 30 s, and the service control, container control and prune routes record
/// NOTHING for it (the integrity writes of VEZHA-211 record an `outcome: unknown` row, these do
/// not: today's agent has no arm for service control, so such a row would describe a command
/// that never ran, and the same rule is kept for the docker routes).
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn a_remote_action_that_times_out_writes_no_audit_row() {
    let (built, _dirs) = agent_app(AgentScript::Silent).await;
    let agent = built.agent.as_ref().unwrap();
    // VEZHA-198: service control is not in this list: it is answered 501 at once, not after 30 s
    let response = call(&built, Some(Who::Owner), "POST", SERVICE_RESTART, None).await;
    assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
    for (path, command) in [(CONTAINER_RESTART, 14), (PRUNE, 18)] {
        let route = IntegrityWrite {
            method: "POST",
            path,
            body: None,
            command_type: command,
            params: "",
            action: "",
            admin_only: false,
            audit: "",
        };
        let mark = agent.mark();
        let response = call_through_the_command_timeout(
            &built,
            &route,
            agent.wait_for("the command at the silent agent", mark, STEP, |r| {
                matches!(r, Received::Command { command_type, .. } if *command_type == command)
                    .then_some(())
            }),
        )
        .await;
        assert_eq!(
            (response.status, code_of(&response).as_deref()),
            (StatusCode::GATEWAY_TIMEOUT, Some("0x000D0013")),
            "{path}: {}",
            response.text()
        );
    }
    assert_eq!(scalar(&built, REMOTE_ACTION_AUDIT_ROWS).await, "0");
}

/// VEZHA-142 QA: service control over the NATS relay (an agent on another node), the other way a
/// command reaches the agent. The row follows the agent's `success` exactly as over the local
/// stream: a success (a JSON output, a text output or none) leaves one row, an agent that failed
/// (`success: false`) and a reply that is not a command result (500, `0x00FF000D`) leave none.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn service_control_over_the_nats_relay_writes_its_row_only_for_a_success() {
    use super::characterization::AgentReply;
    for (reply, status, row) in [
        (AgentReply::Json, StatusCode::OK, "1"),
        (AgentReply::NotJson, StatusCode::OK, "1"),
        (AgentReply::Empty, StatusCode::OK, "1"),
        (AgentReply::Failure, StatusCode::OK, "0"),
        (
            AgentReply::BadEnvelope,
            StatusCode::INTERNAL_SERVER_ERROR,
            "0",
        ),
    ] {
        let dirs = TestDirs::create();
        let built = build_database_app(&SUITE, Env::Nats(reply), &dirs).await;
        // VEZHA-198: whatever the other node's agent would answer, the route answers the fixed 501
        // without publishing anything and writes no row
        let _ = (status, row);
        let before = built
            .nats
            .as_ref()
            .unwrap()
            .published_on("vezha.cmd.")
            .len();
        let response = call(&built, Some(Who::Owner), "POST", SERVICE_RESTART, None).await;
        assert_eq!(
            response.status,
            StatusCode::NOT_IMPLEMENTED,
            "{reply:?}: {}",
            response.text()
        );
        assert_eq!(
            built
                .nats
                .as_ref()
                .unwrap()
                .published_on("vezha.cmd.")
                .len(),
            before,
            "{reply:?}: the 501 was relayed"
        );
        assert_eq!(
            scalar(&built, SERVICE_AUDIT_ROWS).await,
            "0",
            "{reply:?}: {}",
            response.text()
        );
    }
}

/// VEZHA-142 QA: the service name of a row. A name at the edge of the charset (256 characters,
/// `@`, `\`, `:`) is recorded verbatim and whole; a name outside it (257 or 600 characters, a
/// non-ASCII letter, a right-to-left override, NUL, a line feed, a space, a leading `-`, a `/`) is
/// refused with 400 BEFORE anything is sent or written, so no such name ever reaches a row.
#[tokio::test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
async fn the_audited_service_name_is_the_validated_name_whole_and_a_refused_name_writes_nothing() {
    let (built, _dirs) = agent_app(AgentScript::Obliging).await;
    let base = "/api/clusters/{cluster_id}/servers/{server_id}/services";
    let mark = built.agent.as_ref().unwrap().mark();
    let longest = format!("a{}", "b".repeat(255));
    let refused = [
        format!("{longest}b"),
        "c".repeat(600),
        "caf%C3%A9.service".to_string(),
        "nginx%E2%80%AE.service".to_string(),
        "nginx%00.service".to_string(),
        "nginx%0A.service".to_string(),
        "nginx%20.service".to_string(),
        "-nginx.service".to_string(),
        "a%2Fb.service".to_string(),
    ];
    for name in &refused {
        let path = format!("{base}/{name}/restart");
        let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{name}");
    }
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");
    assert!(
        sent_since(built.agent.as_ref().unwrap(), mark).is_empty(),
        "a refused name was sent to the agent"
    );
    let kept = [
        longest.clone(),
        "a".to_string(),
        "getty@tty1.service".to_string(),
        "systemd-fsck@dev-disk-by%5Cx2duuid.service".to_string(),
        "com.apple.metadata.mds".to_string(),
    ];
    for name in &kept {
        let path = format!("{base}/{name}/stop");
        let response = call(&built, Some(Who::Owner), "POST", &path, None).await;
        // VEZHA-198: an accepted name is answered with the fixed 501 (the charset check passed:
        // not a 400), nothing is sent and no row is written; the rows of the whole names
        // (`audit_service_name`, 256 characters) come back when the flag is lifted
        assert_eq!(
            response.status,
            StatusCode::NOT_IMPLEMENTED,
            "{name}: {}",
            response.text()
        );
    }
    assert_eq!(scalar(&built, SERVICE_AUDIT_ROWS).await, "0");
    assert!(
        sent_since(built.agent.as_ref().unwrap(), mark).is_empty(),
        "an accepted name was sent to the agent"
    );
}

/// VEZHA-210 (BERSERK stage 2, round 2): the two `vezha.tunnel-out` relay loops of the browser node
/// (`run_terminal_nats_with_audit` for the terminal, `relay_nats_loop` for VNC and docker exec) drop
/// a frame that does not verify, so a stranger who can publish on the NATS cannot type into a
/// browser's terminal. The authentication is process-wide, so the real test is a CHILD process that
/// installs the key (see `nats_keyed_tests`); this parent runs it. It needs the same database as
/// every test of this suite, which the child inherits through the environment.
#[test]
#[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
fn keyed_tunnel_out_loops_drop_forged_frames() {
    crate::nats_keyed_tests::run_child(
        "http_characterization_streaming_tests::keyed_child::tunnel_out_loops",
        &[],
    );
}

mod keyed_child {
    use super::*;
    use crate::nats_auth::{self, NatsAuth};
    use crate::nats_keyed_tests::{child_prelude, peer};

    #[tokio::test]
    #[ignore = "needs VEZHA_TEST_DATABASE_URL (disposable Postgres, see rust-backend/TESTING.md)"]
    async fn tunnel_out_loops() {
        if !child_prelude() {
            return;
        }
        let dirs = TestDirs::create();
        let built = build_database_app(
            &SUITE,
            Env::Nats(crate::characterization::AgentReply::Json),
            &dirs,
        )
        .await;
        let nats = built.nats.as_ref().unwrap();
        let server = built.fixture.as_ref().unwrap().id("server_id");
        let rejected = || nats_auth::global().expect("keyed").rejected();
        let stranger = NatsAuth::new(vec![9u8; 32]);
        let mut expected_rejections = rejected();

        for (path, start_kind, kind, stop) in [
            (TERMINAL_PATH, "start-terminal", "terminal", "stop-terminal"),
            (VNC, "start-vnc", "vnc", "stop-vnc"),
            (
                CONTAINER_EXEC,
                "start-docker-exec",
                "terminal",
                "stop-docker-exec",
            ),
        ] {
            let (mut ws, session, start) = open_nats_tunnel(&built, path, start_kind).await;
            // the start message the browser node published is itself signed
            assert!(
                start.payload.starts_with(nats_auth::ENVELOPE_MAGIC),
                "{kind}: the start message is an envelope"
            );
            let subject = format!("vezha.tunnel-out.{session}.{kind}.{server}");
            // an unsigned frame, a frame signed with another key and a frame the right key signed
            // for ANOTHER subject: none of them reaches the browser
            nats.inject(&subject, b"FORGED unsigned");
            nats.inject(&subject, &stranger.sign(&subject, b"FORGED other key"));
            nats.inject(
                &subject,
                &peer().sign("vezha.tunnel-out.someone-else.terminal", b"FORGED subject"),
            );
            expected_rejections += 3;
            within(
                &format!("{kind}: the forged frames to be refused"),
                STEP,
                async {
                    while rejected() < expected_rejections {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                },
            )
            .await;
            // the genuine frame is the first the browser sees, and a replay of it is dropped
            let genuine = peer().sign(&subject, b"genuine frame");
            nats.inject(&subject, &genuine);
            nats.inject(&subject, &genuine);
            nats.inject(&subject, &peer().sign(&subject, b"second genuine frame"));
            assert_eq!(
                expect_binary(&mut ws, "the first frame the browser gets").await,
                b"genuine frame".to_vec(),
                "{kind}: a forged frame reached the browser"
            );
            assert_eq!(
                expect_binary(&mut ws, "the frame after the replay").await,
                b"second genuine frame".to_vec(),
                "{kind}: the replay of a frame reached the browser"
            );
            expected_rejections += 1;
            assert_eq!(
                rejected(),
                expected_rejections,
                "{kind}: the replay was counted"
            );

            // the other direction: what the browser types is published to the agent SIGNED, as
            // data, as the text message a terminal takes (resize) or a VNC session sends, and the
            // stop message of the end of the session
            let to_agent =
                |suffix: &str| format!("vezha.tunnel.{server}.to-agent.{session}.{suffix}");
            let signed_on = |subject: String, expected: Vec<u8>| async move {
                within(
                    &format!("{kind}: a signed message on {subject}"),
                    STEP,
                    async {
                        loop {
                            let found = nats.published_on(&subject).iter().any(|p| {
                                p.payload.starts_with(nats_auth::ENVELOPE_MAGIC)
                                    && peer().verify(&subject, &p.payload) == Ok(&expected[..])
                            });
                            if found {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    },
                )
                .await;
            };
            let data_subject = if kind == "terminal" {
                "terminal-data"
            } else {
                "vnc"
            };
            ws.send_binary(b"typed").await;
            signed_on(to_agent(data_subject), b"typed".to_vec()).await;
            let text = r#"{"action":"resize","cols":90,"rows":20}"#;
            ws.send_text(text).await;
            let text_subject = if kind == "terminal" {
                "terminal-resize"
            } else {
                "vnc"
            };
            signed_on(to_agent(text_subject), text.as_bytes().to_vec()).await;
            ws.send_close(1000, "bye").await;
            signed_on(to_agent(stop), Vec::new()).await;
        }
    }
}
