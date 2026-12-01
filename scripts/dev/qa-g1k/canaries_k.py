#!/usr/bin/env python3
"""G1h QA: one-character canaries in the moved code; every one must be seen by the chain.
chain A = qa_purity.py (own lexer), chain B = move-region.py verify-methods --loose (whole tree), chain C = move-region.py verify --loose."""
import os, shutil, subprocess, sys, re

BEFORE = '/t/before/rust-backend/crates/vezha-backend/src'
TIP = '/t/dev/rust-backend/crates/vezha-backend/src'
WORK = '/w/canK'
MR = '/s/tools/move-region.py'
QP = '/s/tools/qa-g1h/qa_purity.py'

if not os.path.isdir(WORK):
    shutil.copytree(TIP, WORK)

CAN = [
    ('K01', 'grpc_modes/runtime_state.rs', 'const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 30;', 'const BOOTSTRAP_TOKEN_TTL_MINUTES: i32 = 31;', 'TTL 30 -> 31 (one numeral)'),
    ('K02', 'grpc_modes/runtime_state.rs', "token.split_once(':')?", "token.split_once(';')?", 'the separator of bootstrap_token_server'),
    ('K03', 'grpc_modes/runtime_state.rs', 'WHERE token_hash = $1 AND server_id = $2 AND expires_at > now() \\\n', 'WHERE token_hash = $1 AND server_id = $2 AND expires_at >= now() \\\n', '> to >= in the take (consume): an expired-at-now token accepted'),
    ('K04', 'grpc_modes/runtime_state.rs', 'SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz > now() \\\n', 'SELECT $1, $2, $3::timestamptz WHERE $3::timestamptz >= now() \\\n', '> to >= in the put-back'),
    ('K05', 'grpc_modes/runtime_state.rs', 'ON CONFLICT (token_hash) DO NOTHING', 'ON CONFLICT (token_hash) DO NOTHINH', 'a letter of the conflict clause of the put-back'),
    ('K06', 'grpc_modes/runtime_state.rs', '.filter(|_| self.on_drop)', '.filter(|_| !self.on_drop)', 'the drop guard of TakenToken inverted (one char)'),
    ('K07', 'grpc_modes/runtime_state.rs', 'self.on_drop = false;', 'self.on_drop = fals;', 'secret_may_be_stored does not clear on_drop (a letter)'),
    ('K08', 'grpc_modes/runtime_state.rs', 'if let Some(session) = self.session.take() {', 'if let Some(sessions) = self.session.take() {', 'a letter in give_back'),
    ('K09', 'grpc_modes/runtime_state.rs', 'if asked != 0 && pool.mark_stalled(asked) {', 'if asked != 1 && pool.mark_stalled(asked) {', '!= 0 to != 1 in within_db_bound_on'),
    ('K10', 'grpc_modes/runtime_state.rs', 'cch::CertCheck::new(!(enforcing && !outcome.is_ok()), serial_hex)', 'cch::CertCheck::new(!(enforcing && outcome.is_ok()), serial_hex)', 'one ! removed in client_cert_admits (verdict inverted)'),
    ('K11', 'grpc_modes/runtime_state.rs', 'StdDuration::from_secs(15);', 'StdDuration::from_secs(16);', 'the production enrolment bound 15 -> 16'),
    ('K12', 'grpc_modes/runtime_state.rs', 'Some(0) => error!(?err, "grpc: business database unavailable"),', 'Some(0) => error!(?err, "grpc: business database unavailable!"),', 'a character in the message of the db() event'),
    ('K13', 'grpc_modes/runtime_state.rs', '#[derive(Clone)]\npub struct GrpcRuntimeState {', '#[derive(clone)]\npub struct GrpcRuntimeState {', 'derive(Clone) -> derive(clone) on GrpcRuntimeState'),
    ('K14', 'grpc_modes/runtime_state.rs', '    pub agent_hub: Arc<AgentHub>,', '    pub(super) agent_hub: Arc<AgentHub>,', 'the one pub field of GrpcRuntimeState narrowed (a visibility change)'),
    ('K15', 'grpc_modes/runtime_state.rs', '    ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,', '    pub(super) ca: Arc<tokio::sync::OnceCell<Arc<crate::ca::CaMaterial>>>,', 'the private ca field widened'),
    ('K16', 'grpc_modes/runtime_state.rs', '    pub(super) state: GrpcRuntimeState,\n    pub(super) token: String,', '    pub(super) token: String,\n    pub(super) state: GrpcRuntimeState,', 'TakenToken: two fields swapped (ORDER)'),
    ('K17', 'grpc_modes/agent_hub.rs', '    pub(super) connections: RwLock<HashMap<Uuid, Registration>>,\n', '', 'a whole AgentHub field deleted (connections)'),
    ('K18', 'grpc_modes/agent_hub.rs', '    pub(super) next_generation: AtomicU64,\n    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,', '    pub(super) latest_telemetry: RwLock<HashMap<Uuid, grpc::TelemetrySample>>,\n    pub(super) next_generation: AtomicU64,', 'AgentHub: two adjacent fields swapped (ORDER matters for init and drop order)'),
    ('K19', 'grpc_modes/agent_hub.rs', '    pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,', '    pub(super) store_gate: Mutex<Option<Arc<tokio::sync::Notifyy>>>,', 'a letter in a field type'),
    ('K20', 'grpc_modes/agent_hub.rs', '    #[cfg(test)]\n    pub(super) stream_cleanups: AtomicU64,', '    #[cfg(tes)]\n    pub(super) stream_cleanups: AtomicU64,', 'a letter in a cfg attribute of a field'),
    ('K21', 'grpc_modes/agent_hub.rs', '#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub(crate) enum TunnelStep', '#[derive(Debug, Clone, Copy, PartialEq, Ed)]\npub(crate) enum TunnelStep', 'a derive of TunnelStep'),
    ('K22', 'grpc_modes/agent_hub.rs', '#[derive(Clone, Default)]\npub(super) struct RemoteOnDemand', '#[derive(Clone, Defaul)]\npub(super) struct RemoteOnDemand', 'a derive of RemoteOnDemand'),
    ('K23', 'grpc_modes/agent_hub.rs', 'self.release.notify_one();', 'self.release.notify_onw();', 'a letter in TunnelGate::release'),
    ('K24', 'grpc_modes/agent_hub.rs', '/// The ids of the entries of `remote_sessions`.', '/// The id of the entries of `remote_sessions`.', 'a letter in a field doc comment'),
    ('K25', 'grpc_modes/agent_hub.rs', '/// Per-server viewer counts for on-demand collection features.', '/// Per-server viewer count for on-demand collection features.', 'a letter in another field doc comment'),
    ('K26', 'grpc_modes/agent_hub.rs', '#[cfg(test)]\n#[derive(Default)]\npub(crate) struct TunnelGate', '#[cfg(not(test))]\n#[derive(Default)]\npub(crate) struct TunnelGate', 'a cfg attribute of TunnelGate'),
]
# whitespace-only (must NOT be seen): a blank line and a space between tokens in a moved method body
WS = [
    ('W01', 'grpc_modes/runtime_state.rs', 'Sha256::digest(token.as_bytes()).to_vec()', 'Sha256::digest( token.as_bytes() ).to_vec()', 'extra spaces between tokens (must be equal)'),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def chain(tree):
    a = run(['python3', QP, BEFORE, tree])[1]
    sa = re.search(r'SUMMARY qa_purity equal=(\d+) visonly=(\d+) words=(\d+) rewrap=(\d+) nonword=(\d+) other=(\d+) removed=(\d+) added=(\d+)', a)
    b = run(['python3', MR, 'verify-methods', '--before', BEFORE, '--after', tree, '--ignore-order', '--allow-visibility', '--loose', '--skip-unreadable'])[1]
    sb = re.search(r'differing=(\d+) changed=(\d+) removed=(\d+) added=(\d+)', b)
    c = run(['python3', MR, 'verify', '--before', BEFORE, '--after', tree, '--loose'])[1]
    sc = set(l for l in c.splitlines() if l.startswith('DIFF'))
    return (sa.groups() if sa else None), (sb.groups() if sb else None), sc, a, b


base = chain(WORK)
print('BASELINE A other/removed/nonword = %s/%s/%s ; B %s ; C DIFF lines %d' % (base[0][5], base[0][6], base[0][4], base[1], len(base[2])))
rows = []
for cid, f, old, new, what in CAN + WS:
    p = os.path.join(WORK, f)
    orig = open(os.path.join(TIP, f), encoding='utf-8', newline='').read()
    n = orig.count(old)
    if n != 1:
        print(cid, 'REFUSED: %d occurrences of the old text' % n)
        continue
    mut = orig.replace(old, new)
    assert mut != orig
    # one character?
    import difflib
    sm = difflib.SequenceMatcher(None, orig, mut, autojunk=False)
    changed = sum(max(i2 - i1, j2 - j1) for op, i1, i2, j1, j2 in sm.get_opcodes() if op != 'equal')
    open(p, 'w', encoding='utf-8', newline='').write(mut)
    try:
        r = chain(WORK)
    finally:
        open(p, 'w', encoding='utf-8', newline='').write(orig)
    a_seen = r[0] != base[0] and (int(r[0][5]) > int(base[0][5]) or int(r[0][6]) > 0 or int(r[0][4]) > 0 or int(r[0][7]) != int(base[0][7]) or int(r[0][0]) != int(base[0][0]))
    b_seen = r[1] != base[1]
    c_seen = r[2] != base[2]
    rows.append((cid, f, changed, a_seen, b_seen, c_seen, what))
    print('%s %-28s chars=%d  A(own lexer)=%s  B(verify-methods --loose)=%s  C(verify --loose)=%s  | %s' % (cid, f, changed, 'SEEN' if a_seen else 'missed', 'SEEN' if b_seen else 'missed', 'SEEN' if c_seen else 'missed', what))
print('SUMMARY canaries=%d chainA=%d chainB=%d chainC=%d anyOf=%d' % (len([r for r in rows if r[0].startswith('K')]),
      len([r for r in rows if r[0].startswith('K') and r[3]]), len([r for r in rows if r[0].startswith('K') and r[4]]), len([r for r in rows if r[0].startswith('K') and r[5]]),
      len([r for r in rows if r[0].startswith('K') and (r[3] or r[4] or r[5])])))
