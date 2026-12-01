#!/usr/bin/env python3
"""hand probes: struct literal and field reads of the token state from OUTSIDE grpc_modes (crate root, http, bootstrap) and from
a sibling child and a grandchild of grpc_modes. usage: hand_probes.py TREE_SRC"""
import sys, os
src = sys.argv[1]
LINES = [
    '#![allow(unused, dead_code, clippy::all)]',
    'fn h01() { let _ = crate::grpc_modes::TakenToken { state: todo!(), token: String::new(), session: None, on_drop: true }; }',
    'fn h02(t: &crate::grpc_modes::TakenToken) { let _ = &t.token; }',
    'fn h03(t: &mut crate::grpc_modes::TakenToken) { t.spent(); }',
    'fn h04(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = &s.business_db; }',
    'fn h05(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = &s.ca; }',
    'fn h06(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = &s.agent_hub; }',
    'fn h07(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = &s.client_cert; }',
    'fn h08() { let _ = crate::grpc_modes::bootstrap_token_hash("x"); }',
    'fn h09() { let _ = crate::grpc_modes::bootstrap_token_server("x"); }',
    'fn h10() { let _ = crate::grpc_modes::BOOTSTRAP_TOKEN_TTL_MINUTES; }',
    'fn h11(h: &crate::grpc_modes::AgentHub) { let _ = &h.connections; }',
    'fn h12(h: &crate::grpc_modes::AgentHub) { let _ = &h.tunnel_senders; }',
    'fn h13() { let _ = crate::grpc_modes::BootstrapSession { server_id: uuid::Uuid::nil(), expires_at: todo!() }; }',
    'fn h14() { let _ = crate::grpc_modes::TokenFate::Restored; }',
    'fn h15(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = s.consume_bootstrap_token("x"); }',
    'fn h16(s: &crate::grpc_modes::GrpcRuntimeState) { let _ = s.db(); }',
    'fn h17() { let _ = crate::grpc_modes::within_db_bound_on::<()>; }',
    'fn h18() { let _ = crate::grpc_modes::RemoteOnDemand::default(); }',
    'fn h19() { let _ = crate::grpc_modes::agent_hub::AgentHub::new; }',
    'fn h20() { let _ = crate::grpc_modes::runtime_state::GrpcRuntimeState::new; }',
    'fn h21() { let _ = crate::grpc_modes::unissued_bootstrap_token(); }',
    'fn h22(h: &crate::grpc_modes::AgentHub) { let _ = h.close_stalled_tunnel; }',
]
text = '\n'.join(LINES) + '\n'
places = {'top': ('', 'main.rs'), 'http': ('http', 'http/mod.rs'), 'boot': ('bootstrap', 'bootstrap/mod.rs'),
          'in': ('grpc_modes', 'grpc_modes.rs'), 'gc': ('grpc_modes/agent_stream', 'grpc_modes/agent_stream.rs')}
for pl, (d, parent) in places.items():
    rel = {'top': 'qa_hp_top.rs', 'http': 'http/qa_hp_http.rs', 'boot': 'bootstrap/qa_hp_boot.rs', 'in': 'grpc_modes/qa_hp_in.rs', 'gc': 'grpc_modes/agent_stream/qa_hp_gc.rs'}[pl]
    os.makedirs(os.path.dirname(os.path.join(src, rel)) or src, exist_ok=True)
    open(os.path.join(src, rel), 'w', newline='').write(text)
    pp = os.path.join(src, parent)
    s = open(pp, newline='').read()
    stem = os.path.basename(rel)[:-3]
    open(pp, 'w', newline='').write(s + '\n#[cfg(test)]\nmod %s;\n' % stem)
print('hand probes installed:', len(LINES) - 1)
