# Wire conformance fixtures

Recorded gRPC frames of the Vezha wire (`vezha.v1`): the bytes an agent sends to a server and the bytes a server sends
back. Any implementation of the contract in `proto/vezha/v1/` must

1. DECODE every frame below into the message the table names, and
2. ENCODE that message again to exactly the same bytes, header included.

This directory is the ONE copy of the frames. The agent does the check in `agent/tests/conformance.rs` (with
`agent/tests/qa_conformance.rs`, which also reads the field NAMES of the `.proto` files) and the server implementation does
it against these same files: nothing is copied between the two.

These files are test data, not contract: `proto/CONTRACT_VERSION` does not move when a fixture is added. A change to the
bytes of an EXISTING frame is a wire change, though: review it as one (see "Changing a fixture").

## File format

One file per frame, named `<name>.frame.hex`:

* ASCII, one line of lower-case hex digits (`0-9a-f`, an even number of them), then one line feed. Nothing else: no
  spaces, no upper case, no second line, no `0x`. (A checkout that turned the line feed into CR LF is read too; the
  repository pins these files to LF in `.gitattributes`.)
* The hex is the frame exactly as it travels in an HTTP/2 DATA frame of a gRPC call:

| Bytes | Content |
|---|---|
| 0 | the compression flag, always `00` (uncompressed) |
| 1 to 4 | the length of the message, unsigned, big endian |
| 5 to the end | the protobuf message (`length` bytes) |

A frame is valid when its length is exactly `5 + length`. There is one message per frame, so an `AgentStream` message and
a unary request or response each have their own file.

Three files of the directory are not frames:

* `README.md`: this description. The agent test fails when a frame has no row in the table below, or a row names no frame.
* `pins.txt`: the sha256 of every frame, one line `<64 hex digits>  <name>.frame.hex`, sorted by name. Written by the
  recorder in the same run as the frames. A decode and encode alone does not see a changed byte inside a string or a
  number (it decodes to another value and encodes to itself): the pin does.
* `CHANGES.md`: the log of frames that were changed or removed (see "Changing a fixture").

The agent test fails when a file is here that its list does not name, and when a listed file is missing.

## The frames

The agent end of `AgentStream` (`AgentControl` service, `agent_control.proto`) sends an `AgentToServer` and receives a
`ServerToAgent`; the `oneof payload` variant is part of what the frame is. The Enrollment calls (`enrollment.proto`) are
unary: the request and the response are one message each.

The first 29 frames are the bytes of the contract before 1.1.0. The frames after them were added with the contract 1.1.0
to 1.3.0 and to cover what the first ones did not: EVERY field of the messages, EVERY value of the enums the wire
carries, one `Command` for each `CommandType`, and the file messages of the MCP read-only access as they travel.

### Recorded first (29 frames)

| File (without `.frame.hex`) | Message |
|---|---|
| `agent_hello` | `AgentToServer.hello`: the Hello of an agent before contract 1.1.0 (no `capabilities`) |
| `agent_telemetry` | `AgentToServer.telemetry`: a sample with one metric |
| `agent_telemetry_full` | `AgentToServer.telemetry`: every nested message type set, extreme integer and float values |
| `agent_heartbeat` | `AgentToServer.heartbeat` |
| `agent_command_result` | `AgentToServer.command_result` (`success` false, `exit_code` -1) |
| `agent_user_session_event` | `AgentToServer.user_session_event` (a timestamp with nanoseconds) |
| `agent_removable_storage_event` | `AgentToServer.removable_storage_event` |
| `agent_vnc_data` | `AgentToServer.vnc_data` (the 256 byte values) |
| `agent_terminal_data` | `AgentToServer.terminal_data` (terminal bytes that are not UTF-8) |
| `server_welcome_admitted` | `ServerToAgent.welcome`, admitted, with a metric config |
| `server_welcome_rejected` | `ServerToAgent.welcome`, rejected, with a reason and a text |
| `server_welcome_full` | `ServerToAgent.welcome` with every field set |
| `server_welcome_to_unknown_server_wire` | `ServerToAgent.welcome`: the rejection a server wrote on the wire to an agent that it does not know |
| `server_command` | `ServerToAgent.command` (`TERMINAL_STOP`, one `params` entry) |
| `server_session_evicted` | `ServerToAgent.session_evicted` |
| `server_policy_update` | `ServerToAgent.policy_update` |
| `server_config_update` | `ServerToAgent.config_update` |
| `server_vnc_data` | `ServerToAgent.vnc_data` |
| `server_terminal_data` | `ServerToAgent.terminal_data` |
| `enrol_join_with_otp_request` | `JoinWithOtpRequest` |
| `enrol_join_with_otp_response` | `JoinWithOtpResponse` |
| `enrol_reconnect_with_otp_request` | `ReconnectWithOtpRequest` |
| `enrol_reconnect_with_otp_response` | `ReconnectWithOtpResponse` |
| `enrol_mint_cert_request` | `MintCertRequest`: the first mint, by bootstrap token |
| `enrol_mint_cert_response` | `MintCertResponse` |
| `enrol_mint_cert_renewal_request` | `MintCertRequest`: the renewal by proof of identity (additive fields) |
| `enrol_mint_cert_renewal_response` | `MintCertResponse` of a renewal |
| `enrol_acknowledge_identity_rotation_request` | `AcknowledgeIdentityRotationRequest` |
| `enrol_acknowledge_identity_rotation_response` | `AcknowledgeIdentityRotationResponse` |

### Agent to server, added

| File (without `.frame.hex`) | Message |
|---|---|
| `agent_hello_capabilities` | `AgentToServer.hello`: every field of `Hello` set, `capabilities` included (contract 1.1.0), `identity_timestamp` above 2^31 |
| `agent_telemetry_distinct` | `AgentToServer.telemetry`: every field of every nested message set to a value of its own; `ProcessGroupKind` HOST and DOCKER; `ContainerState` EXITED, PAUSED, RESTARTING, CREATED, REMOVING, DEAD |
| `agent_command_result_success` | `AgentToServer.command_result`: `success` true |
| `agent_command_result_full` | `AgentToServer.command_result`: every field set (`success` true, `output`, `error`, `exit_code`) |
| `agent_user_session_event_login_failure` | `AgentToServer.user_session_event`: `LOGIN_FAILURE`, every field set |
| `agent_user_session_event_logout` | `AgentToServer.user_session_event`: `LOGOUT` |
| `agent_removable_storage_event_unmounted` | `AgentToServer.removable_storage_event`: `UNMOUNTED`, every field set, `free_delta_bytes` negative |
| `agent_vnc_data_started` | `AgentToServer.vnc_data`: `STARTED` |
| `agent_vnc_data_stopped` | `AgentToServer.vnc_data`: `STOPPED` |
| `agent_vnc_data_error` | `AgentToServer.vnc_data`: `ERROR` |
| `agent_terminal_data_echo` | `AgentToServer.terminal_data`: `DATA`, `input_mode` `ECHO` |
| `agent_terminal_data_no_echo` | `AgentToServer.terminal_data`: `DATA`, `input_mode` `NO_ECHO` |
| `agent_terminal_started` | `AgentToServer.terminal_data`: action `STARTED` |
| `agent_terminal_exited` | `AgentToServer.terminal_data`: action `EXITED` |

### Agent to server, the answers to the file commands (contract 1.1.0 to 1.3.0)

The file commands (`FS_LIST`, `FS_STAT`, `FS_READ`, `MCP_PROBE`) carry their messages as protobuf, then standard base64
with padding, inside a string of a frame: the request in `Command.params["req"]`, the answer in `CommandResult.output`.
The frame is the envelope as it travels; the test also decodes the base64 and checks the carried message the same way.

| File (without `.frame.hex`) | Message |
|---|---|
| `agent_command_result_fs_list` | `AgentToServer.command_result` (`success` true), `output` = `FsListResponse`: four `FsEntry` of the four `FsEntryType` values, `next_cursor`, `skipped` |
| `agent_command_result_fs_stat` | `AgentToServer.command_result` (`success` true), `output` = `FsStatResponse` with an `FsEntry` |
| `agent_command_result_fs_read` | `AgentToServer.command_result` (`success` true), `output` = `FsReadResponse`: every field set (`data`, offsets, `eof`, `sha256`, `mtime_unix`, `mtime_nsec`) |
| `agent_command_result_mcp_probe` | `AgentToServer.command_result` (`success` true), `output` = `McpProbeResponse`: every field set |
| `agent_command_result_fs_error_disabled` | `AgentToServer.command_result` (`success` false, `error` `mcp_fs_disabled`), `output` = `FsStatResponse` with `error` `DISABLED` and a `detail` |
| `agent_command_result_fs_error_denied` | the same with `error` `DENIED`, body `FsReadResponse` |
| `agent_command_result_fs_error_not_found` | the same with `error` `NOT_FOUND`, body `McpProbeResponse` (it has no `detail`) |
| `agent_command_result_fs_error_too_large` | the same with `error` `TOO_LARGE`, body `FsListResponse` |
| `agent_command_result_fs_error_not_regular` | the same with `error` `NOT_REGULAR`, body `FsStatResponse` |
| `agent_command_result_fs_error_binary` | the same with `error` `BINARY`, body `FsReadResponse` |
| `agent_command_result_fs_error_io_error` | the same with `error` `IO_ERROR`, body `McpProbeResponse` |
| `agent_command_result_fs_error_unsupported_platform` | the same with `error` `UNSUPPORTED_PLATFORM`, body `FsListResponse` |
| `agent_command_result_fs_error_bad_request` | the same with `error` `BAD_REQUEST`, body `FsStatResponse` |
| `agent_command_result_fs_error_busy` | the same with `error` `BUSY`, body `FsReadResponse` |
| `agent_command_result_fs_error_timeout` | the same with `error` `TIMEOUT`, body `McpProbeResponse` |
| `agent_command_result_fs_refused_before_decoding` | `AgentToServer.command_result` (`success` false, `error` `mcp_fs_disabled`), no `output`: the agent refused before it decoded anything |

### Server to agent, added

| File (without `.frame.hex`) | Message |
|---|---|
| `server_welcome_ignore_geo_360` | `ServerToAgent.welcome`: admitted, `IngestMode` `IGNORE`, `ignore_reasons` all four (`LICENSE_EXPIRED`, `PLATFORM_PAUSED`, `GEO_BLOCKED`, `IP_MISMATCH`), `LicenseLevel` `360`, `IpMismatchPolicy` `REJECT`, a metric config with a HOST watch |
| `server_welcome_license_720_allow` | `ServerToAgent.welcome`: admitted, `LicenseLevel` `720`, `IpMismatchPolicy` `ALLOW` |
| `server_welcome_rejected_invalid_cert` | `ServerToAgent.welcome`: rejected, `RejectionReason` `INVALID_CERT` |
| `server_welcome_rejected_ip_mismatch` | `ServerToAgent.welcome`: rejected, `RejectionReason` `IP_MISMATCH_REJECTED` |
| `server_welcome_rejected_cluster_disabled` | `ServerToAgent.welcome`: rejected, `RejectionReason` `CLUSTER_DISABLED` |
| `server_policy_update_ignore` | `ServerToAgent.policy_update`: `IGNORE` with the four `ignore_reasons`, `LicenseLevel` `360`, `REJECT` |
| `server_policy_update_720_allow` | `ServerToAgent.policy_update`: `LicenseLevel` `720`, `ALLOW` |

`ServerToAgent.command`, one frame for each `CommandType` (`server_command` above is `TERMINAL_STOP`). The type in the
file name is the type in the frame; `params` has the one entry the agent reads for that command, or none where the
command takes none.

| File (without `.frame.hex`) | Message |
|---|---|
| `server_command_restart_service` | `command`: `RESTART_SERVICE` (`params["name"]`) |
| `server_command_exec_shell` | `command`: `EXEC_SHELL` (`params["command"]`) |
| `server_command_vnc_start` | `command`: `VNC_START` (`params["session_id"]`) |
| `server_command_vnc_stop` | `command`: `VNC_STOP` (`params["session_id"]`) |
| `server_command_ssh_key_add` | `command`: `SSH_KEY_ADD` (`params["public_key"]`) |
| `server_command_ssh_key_remove` | `command`: `SSH_KEY_REMOVE` (`params["public_key"]`) |
| `server_command_cert_renew` | `command`: `CERT_RENEW` (no `params`) |
| `server_command_terminal_start` | `command`: `TERMINAL_START` (`params["session_id"]`) |
| `server_command_start_service` | `command`: `START_SERVICE` (`params["name"]`) |
| `server_command_stop_service` | `command`: `STOP_SERVICE` (`params["name"]`) |
| `server_command_docker_container_start` | `command`: `DOCKER_CONTAINER_START` (`params["container_id"]`) |
| `server_command_docker_container_stop` | `command`: `DOCKER_CONTAINER_STOP` (`params["container_id"]`) |
| `server_command_docker_container_restart` | `command`: `DOCKER_CONTAINER_RESTART` (`params["container_id"]`) |
| `server_command_docker_container_logs` | `command`: `DOCKER_CONTAINER_LOGS` (`params["container_id"]`) |
| `server_command_docker_exec_start` | `command`: `DOCKER_EXEC_START` (`params["container_id"]`) |
| `server_command_docker_exec_stop` | `command`: `DOCKER_EXEC_STOP` (`params["session_id"]`) |
| `server_command_docker_image_prune` | `command`: `DOCKER_IMAGE_PRUNE` (no `params`) |
| `server_command_upgrade_agent` | `command`: `UPGRADE_AGENT` (`params["download_url"]`) |
| `server_command_web_forensic_start` | `command`: `WEB_FORENSIC_START` (`params["days"]`) |
| `server_command_web_forensic_status` | `command`: `WEB_FORENSIC_STATUS` (`params["report_id"]`) |
| `server_command_web_forensic_fetch` | `command`: `WEB_FORENSIC_FETCH` (`params["report_id"]`) |
| `server_command_web_forensic_delete` | `command`: `WEB_FORENSIC_DELETE` (`params["report_id"]`) |
| `server_command_dir_watch_get` | `command`: `DIR_WATCH_GET` (`params["watch_id"]`) |
| `server_command_dir_watch_set` | `command`: `DIR_WATCH_SET` (`params["path"]`) |
| `server_command_dir_watch_delete` | `command`: `DIR_WATCH_DELETE` (`params["watch_id"]`) |
| `server_command_dir_watch_reset_baseline` | `command`: `DIR_WATCH_RESET_BASELINE` (`params["watch_id"]`) |
| `server_command_dir_snapshot_list` | `command`: `DIR_SNAPSHOT_LIST` (`params["watch_id"]`) |
| `server_command_dir_diff_start` | `command`: `DIR_DIFF_START` (`params["from_ts"]`) |
| `server_command_dir_diff_status` | `command`: `DIR_DIFF_STATUS` (`params["report_id"]`) |
| `server_command_dir_diff_fetch` | `command`: `DIR_DIFF_FETCH` (`params["report_id"]`) |
| `server_command_dir_diff_delete` | `command`: `DIR_DIFF_DELETE` (`params["report_id"]`) |
| `server_command_dir_snapshot_run_now` | `command`: `DIR_SNAPSHOT_RUN_NOW` (`params["watch_id"]`) |
| `server_command_dir_watch_list` | `command`: `DIR_WATCH_LIST` (no `params`) |
| `server_command_fs_list` | `command`: `FS_LIST`, `params["req"]` = `FsListRequest` (every field: `path`, `cursor`, `limit`, two `roots`) |
| `server_command_fs_stat` | `command`: `FS_STAT`, `params["req"]` = `FsStatRequest` |
| `server_command_fs_read` | `command`: `FS_READ`, `params["req"]` = `FsReadRequest` (every field: `path`, `offset` above 2^40, `length`, `allow_binary`, two `roots`) |
| `server_command_mcp_probe` | `command`: `MCP_PROBE`, `params["req"]` = `McpProbeRequest` |

### Enrollment

The 10 Enrollment frames are in the first table. Nothing else of this contract is a frame: `live_view.proto` (a service
between the server and a browser, which neither the agent nor the server implementation builds) has none.

## Frames with the same bytes

`enrol_mint_cert_request` and `enrol_reconnect_with_otp_response` are the same bytes: `MintCertRequest { bootstrap_token }`
and `ReconnectWithOtpResponse { bootstrap_token }` have the same shape on the wire, and the two first frames hold the same
token. Decoding either file as the other type passes, so the type of those two frames lives in the file name and in the
case of the test, and nowhere else. They stay as recorded (a recorded frame is not changed to tell it apart); the agent test
refuses any OTHER pair of frames with identical bytes, so a new frame must carry values of its own.

Nothing in a frame is a real host, address, name, certificate or secret: the identifiers are made up, the certificate and key
fields hold the bytes `cert` and `key`, and the strings of the added frames are the name of their field with a counter
(`hostname-3`).

Rules for the content, so that a re-encode is deterministic and a change of the contract cannot hide:

* every map field has ONE entry (the generated Rust types keep maps in a `HashMap`, whose iteration order is random per
  process, so a map with two entries is encoded in a different order from run to run);
* no unknown field: a frame must be made of fields that the `.proto` files define. A field that a decoder does not know
  is dropped by it and the re-encode then differs, which is how a drifted contract shows up;
* the frames added after the first 29 set EVERY field of the messages they hold, each to a value of its own (no two fields
  of a message share a value, a string says which field it was written to), an `int64` above 2^32, a `uint64` above 2^40
  and a double that a float cannot hold. So a field that is renumbered, retyped or swapped with another of its type
  decodes to a value under the wrong name or to other bytes, and the tests turn red.

## How the frames are recorded

The server implementation records them from typed messages in its wire-compatibility tests: the test builds each message
(a struct literal that names every field, so a field the contract gains stops it from compiling), encodes it, puts the
5-byte header in front and compares the bytes with the file. Run with the environment variable
`VEZHA_WIRE_FIXTURES_RECORD=1`, the same test rewrites the files, and `pins.txt` with them, in this directory. The
server tests read this directory too (`proto/conformance` of the repository), so there is no second copy to keep equal.

What the frames are evidence of:

* 25 of the first 29 frames were recorded BEFORE the server moved to its current tonic and prost versions (from tonic 0.12 /
  prost 0.13 to 0.14) and are unchanged since: a library upgrade that changed an encoding would fail the comparison.
  The frame `server_welcome_to_unknown_server_wire` is not built by the test: it is the bytes that the real ingress server
  wrote to a socket.
* the four frames `enrol_mint_cert_renewal_request`, `enrol_mint_cert_renewal_response`,
  `enrol_acknowledge_identity_rotation_request` and `enrol_acknowledge_identity_rotation_response`, and every frame of the
  tables "added", were recorded on the CURRENT versions. They are evidence of the contract (the field numbers, types and enum
  values, as the `.proto` files define them), not of a library upgrade.

## Changing a fixture

* ADDING a frame: record it (the recorder writes the file and its pin), add a case to `agent/tests/conformance.rs` (the
  message type and, for a stream message, the `oneof` variant) and a row to the table above. Use only fields that exist in
  the `.proto` files. A new frame needs no entry in `CHANGES.md`.
* CHANGING the bytes of an existing frame is a wire change, not a test update: old agents and old servers still hold the
  old bytes. Read it against `CONTRIBUTING.md` ("Changing the wire contract") and, in the same change, move
  `proto/CONTRACT_VERSION` and add one row to `CHANGES.md` (the frame, the new contract version, the reason). The
  pins and the recorder make the change visible; `scripts/ci/check-conformance-changes.sh` makes it unavoidable: it
  compares the directory with the base of the change and fails when an existing frame changed or disappeared without a new
  version and a new row. The script is part of this repository and runs in the pull-request job `wire-frames` (with the full
  history, the base commit passed explicitly; the guard code comes from the base commit, so a pull request cannot weaken it).
  You can run it yourself: `bash scripts/ci/check-conformance-changes.sh` (it compares with `origin/main`, or pass
  `--base <commit>`). Where it has no base to compare with it says SKIPPED on stderr, and under `CI` it fails instead.
* REMOVING a frame needs the same: it was evidence of what an agent in the field sends or accepts. Deleting the whole
  directory (or every frame) is the largest wire change there is and always fails: no `CHANGES.md` is left to carry the rows
  (to retire the frames keep this directory with `CHANGES.md` and one row per retired frame).
* The recorder refuses to run where `CI` is set (`VEZHA_WIRE_FIXTURES_RECORD_ALLOW_CI=1` overrides on purpose), and it does
  not rewrite what exists: a frame whose bytes would change, a hand-edited pin or a pin of a missing frame is listed and
  stops the run until you acknowledge it with `VEZHA_WIRE_FIXTURES_RECORD_CHANGED=1` (after the version bump and the row).
* A frame name uses only `a-z`, `0-9`, `_`, `.` and `-` (the guard reads names verbatim, and git quotes any other name);
  the agent's and the server's tests reject others.
* The mirror pin of the private repository covers this directory (`proto.lock`), so every change here is re-pinned
  there when the mirror is synced.
