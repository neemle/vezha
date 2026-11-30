# VEZHA-37 AgentHub (d): the split of `impl AgentHub` of grpc_modes.rs into its six groups (G1e QA section 11,
# trial of G1f QA section 11). Reconstructed against the grpc_modes.rs of main d03b0896 (93 methods in ONE block);
# every method is named (no a..b ranges), so `methods --blocks-of GROUP` can find the blocks of a group at any time,
# also after some of them have moved to child files.
#
# In file order the groups are 17 runs (config 2, registration 2, tunnels 5, ingest 4, commands 3, publish 1);
# the default split makes 17 blocks and moves no method:
#   python3 scripts/dev/move-region.py split-impl --src grpc_modes.rs --spec scripts/dev/agenthub-split.spec
# (`--regroup --order-out FILE` would make 6 blocks and reorder the methods; merge-impl --order puts them back).
# When the hub gains or loses a method the spec is refused (a method in no group / an unknown name) until it is
# edited: nothing is ever guessed. The "tunnels" group holds 32 methods; the d6 slice may cut it in two files.
impl: impl AgentHub

config: new with_flap_limit get_viewer_counts increment_viewers decrement_viewers push_collection_config
    set_cluster_collectors set_nats_for_config set_license_days get_license_days ensure_nats_relay
    stop_nats_relay new_with_flap_limit
registration: register register_relaying flap_verdict notify_replaced_stream deregister_if_current
    deregister_relaying end_registration close_tunnels_of close_tunnels_where publish_closed publish_end_message
    closed_batches_in_flight eviction_log_len eviction_log_entries refused_streams_len stream_cleanups
tunnels: live_session_counts live_session_counts_of count_live_sessions track_remote_session tunnel_count
    tunnel_sessions current_generation hold_tunnel_registry gate_tunnel_step pass_tunnel_gate send_terminal_data
    send_vnc_data register_tunnel_guarded register_tunnel_with_stop record_nats_session forget_nats_session
    nats_session_count route_agent_tunnel_frame admit_tunnel_out classify_tunnel_out
    set_tunnel_out_requires_owner tunnel_relay_stats deliver_tunnel_data_from note_input_mode known_input_modes
    forget_published_input_mode deliver_tunnel_data end_session_of_agent companions_with_queued_frames
    tunnel_send_timeout set_tunnel_send_timeout close_stalled_tunnel
ingest: is_online connected_count store_telemetry gate_stores ungate_stores latest_telemetry bind_ingest_gate
    unbind_ingest_gate ingest_drop_reason ip_mismatch_ignored_of ingest_mode_drops ingest_gates_len
    telemetry_ingest_stats panic_on_next_telemetry
commands: send_command fire_command fire_command_on_tunnel send_payload send_to_agent send_bounded
    agent_send_timeout set_agent_send_timeout agent_channel_room evict_stuck_stream sender_of
    fail_command_waiters await_result deliver_command_result
publish: publish_to_nats_bounded publish_to_redis_bounded set_nats_publish_bound set_redis_publish_bound
