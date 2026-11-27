# Wire conformance fixtures

Recorded gRPC frames of the Vezha wire (`vezha.v1`): the bytes an agent sends to a server and the bytes a server sends
back. Any implementation of the contract in `proto/vezha/v1/` must

1. DECODE every frame below into the message the table names, and
2. ENCODE that message again to exactly the same bytes, header included.

The agent does this in `agent/tests/conformance.rs` (`cd agent && cargo test --locked conformance`). A server
implementation is expected to do the same against its own copy of this directory.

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

`README.md` is the only file in the directory that is not a frame. The agent test fails when a file is here that its list
does not name, and when a listed file is missing.

## The frames

The agent end of `AgentStream` (`AgentControl` service, `agent_control.proto`) sends an `AgentToServer` and receives a
`ServerToAgent`; the `oneof payload` variant is part of what the frame is. The Enrollment calls (`enrollment.proto`) are
unary: the request and the response are one message each.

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
| `server_command` | `ServerToAgent.command` (one `params` entry) |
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

Nothing in a frame is a real host, address, name, certificate or secret: addresses are documentation addresses
(RFC 5737) or private and link-local test addresses, the identifiers are made up, the certificate and key fields
hold the bytes `cert` and `key`.

Rules for the content, so that a re-encode is deterministic:

* every map field has ONE entry (the generated Rust types keep maps in a `HashMap`, whose iteration order is random per
  process, so a map with two entries is encoded in a different order from run to run);
* no unknown field: a frame must be made of fields that the `.proto` files define. A field that a decoder does not know
  is dropped by it and the re-encode then differs, which is how a drifted contract shows up.

## How the frames are recorded

The server implementation records them from typed messages in its wire-compatibility tests: the test builds each
message, encodes it, puts the 5-byte header in front and compares the bytes with the file. Run with the environment
variable `VEZHA_WIRE_FIXTURES_RECORD=1`, the same test rewrites the files instead of comparing. They were recorded
BEFORE the server moved to its current tonic and prost versions and are unchanged since, which is what makes them
evidence: a library upgrade that changed an encoding would fail the comparison. The frame
`server_welcome_to_unknown_server_wire` is not built by the test: it is the bytes that the real ingress server wrote to
a socket.

The recording stays with the server's tests; this directory is a byte-identical copy that the agent (and, later, the
server) reads. The two are compared byte for byte in the private repository's CI.

## Changing a fixture

* ADDING a frame: record it, add the file, add a case to `agent/tests/conformance.rs` (the message type and, for a
  stream message, the `oneof` variant), its sha256 pin in the same file (the failing test prints the value) and a row
  to the table above. Use only fields that exist in the `.proto` files.
* CHANGING the bytes of an existing frame is a wire change, not a test update. The test pins the sha256 of every frame,
  so any changed byte (also one that still decodes, such as a letter inside a string) fails until the pin is moved.
  Say in the pull request why the contract moved, and read it against `CONTRIBUTING.md` ("Changing the wire
  contract"): old agents and old servers still hold the old bytes.
* REMOVING a frame needs the same review: it was evidence of what an agent in the field sends or accepts.
* The mirror pin of the private repository covers this directory (`proto.lock`), so every change here is re-pinned
  there when the mirror is synced.
