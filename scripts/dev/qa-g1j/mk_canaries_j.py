#!/usr/bin/env python3
"""Builds canaries_j.py from canaries.py: same chains, G1j sites."""
import re
src = open('/s/canaries.py').read()
start = src.index('CAN = [')
end = src.index('# whitespace-only')
new_can = r'''CAN = [
    ('J01', 'grpc_modes/hub_config.rs', 'if new_val == 1 {', 'if new_val == 2 {', '== 1 to == 2 in increment_viewers (config)'),
    ('J02', 'grpc_modes/hub_config.rs', 'if prev <= 1 {', 'if prev < 1 {', '<= to < in decrement_viewers (config)'),
    ('J03', 'grpc_modes/hub_config.rs', 'if counts.containers.load(Ordering::Relaxed) > 0', 'if counts.containers.load(Ordering::Relaxed) >= 0', '> to >= in push_collection_config (config)'),
    ('J04', 'grpc_modes/hub_config.rs', '"web_stats_viewers": counts', '"web_stat_viewers": counts', 'a letter in a json key literal of push_collection_config'),
    ('J05', 'grpc_modes/hub_tunnels.rs', 'if open >= NATS_SESSIONS_PER_SERVER_MAX {', 'if open > NATS_SESSIONS_PER_SERVER_MAX {', '>= to > in record_nats_session (tunnels-rest)'),
    ('J06', 'grpc_modes/hub_tunnels.rs', '&& owner.is_none() {', '&& owner.is_some() {', 'is_none to is_some in classify_tunnel_out (tunnels-rest)'),
    ('J07', 'grpc_modes/hub_tunnels.rs', '.swap(value, Ordering::SeqCst) != value)', '.swap(value, Ordering::SeqCst) == value)', '!= to == in note_input_mode (tunnels-rest)'),
    ('J08', 'grpc_modes/hub_tunnels.rs', 'tunnel.tx.capacity() < tunnel.tx.max_capacity()', 'tunnel.tx.capacity() <= tunnel.tx.max_capacity()', '< to <= in companions_with_queued_frames (private)'),
    ('J09', 'grpc_modes/hub_tunnels.rs', 'from_millis(self.tunnel_send_timeout_ms.load(Ordering::Relaxed))', 'from_millis(self.tunnel_send_timeout_ms.load(Ordering::SeqCst))', 'Relaxed to SeqCst in tunnel_send_timeout'),
    ('J10', 'grpc_modes/hub_registration.rs', '.close_tunnels_where(server_id, |recorded| recorded < generation)', '.close_tunnels_where(server_id, |recorded| recorded <= generation)', '< to <= in register_relaying (registration)'),
    ('J11', 'grpc_modes/hub_registration.rs', 'NOT evicting it \\\n', 'NOT evicting It \\\n', 'a letter in the multi-line literal of the flap warning (line 1)'),
    ('J12', 'grpc_modes/hub_registration.rs', '\\\n                 (two live processes', '\\\n                (two live processes', 'one leading space of the continuation line of the same literal'),
    ('J13', 'grpc_modes/hub_registration.rs', 'the flap breaker \\\n', 'the flap breaker  \\\n', 'an extra space before the backslash of the end_registration literal'),
    ('J14', 'grpc_modes/hub_registration.rs', 'self.close_tunnels_where(server_id, |recorded| recorded == generation)', 'self.close_tunnels_where(server_id, |recorded| recorded != generation)', '== to != in close_tunnels_of'),
    ('J15', 'grpc_modes/cleanup.rs', '(a panic, or the task was \\\n', '(a panic, or the task was  \\\n', 'an extra space in the multi-line literal of the cleanup Drop warning'),
    ('J16', 'grpc_modes/hub_types.rs', '(NATS connection \\\n', '(NATS connection  \\\n', 'an extra space in a multi-line literal of publish_closed_batch (d1-rest item)'),
    ('J17', 'grpc_modes/hub_registration.rs', '"agent registered in hub"', '"agent registered in hub."', 'a dot in the info! of register_relaying'),
]
'''
src = src[:start] + new_can + src[end:]
src = src.replace("WORK = '/w/canA'", "WORK = '/w/canJ'").replace("QP = '/w/qa_purity.py'", "QP = '/s/qa_purity.py'").replace("MR = '/t/tip/scripts/dev/move-region.py'", "MR = '/s/move-region.py'")
src = src.replace("if n != 1 and cid != 'C14':", "if n != 1:").replace("    if cid == 'C14':\n        mut = orig.replace(old, new, 1)\n    else:\n        mut = orig.replace(old, new)", "    mut = orig.replace(old, new)")
open('/w/canaries_j.py', 'w').write(src)
print('ok')
