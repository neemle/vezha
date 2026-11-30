# VEZHA-37 AgentHub (d): the split of `impl AgentHub` of grpc_modes.rs into its six groups (G1e QA section 11,
# trial of G1f QA section 11). Reconstructed against the grpc_modes.rs of main d03b0896 (93 methods in ONE block).
# The groups are not contiguous: in file order they are 17 runs (config 2, registration 2, tunnels 5, ingest 4,
# commands 3, publish 1). Used by:
#   python3 scripts/dev/move-region.py split-impl --src grpc_modes.rs --spec scripts/dev/agenthub-split.spec
# (default mode "runs": 17 blocks in file order, no method moves; `--regroup --order-out FILE` makes 6 blocks).
# A range `a..b` is every method from a to b in file order, both included. When the hub gains a method the spec
# is refused (a method in no group) until the new name is added: nothing is ever guessed.
impl: impl AgentHub

config: new..stop_nats_relay new_with_flap_limit
registration: register..refused_streams_len stream_cleanups
tunnels: live_session_counts..hold_tunnel_registry gate_tunnel_step..pass_tunnel_gate
    send_terminal_data..tunnel_relay_stats deliver_tunnel_data_from..set_tunnel_send_timeout
    close_stalled_tunnel
ingest: is_online..ungate_stores latest_telemetry bind_ingest_gate..telemetry_ingest_stats panic_on_next_telemetry
commands: send_command..fire_command_on_tunnel send_payload..agent_channel_room evict_stuck_stream..deliver_command_result
publish: publish_to_nats_bounded..set_redis_publish_bound
