#!/usr/bin/env python3
"""G1i QA: one-character canaries in the 11 moved tunnel methods (and two controls in the unmoved root);
every one must be seen by the chains.  Same three chains as scripts/dev/qa-g1h/canaries.py:
  A = qa_purity.py (own lexer), B = move-region.py verify-methods --loose (whole tree), C = move-region.py verify --loose.
Paths are the ones of the QA container: BEFORE = main (37a4e387), TIP = the dev tip (e0ceffa1)."""
import os, shutil, subprocess, re, difflib

BEFORE = os.environ.get('QA_BEFORE_ROOT', '/t/main') + '/rust-backend/crates/vezha-backend/src'
TIP = os.environ.get('QA_TIP_ROOT', '/t/tip') + '/rust-backend/crates/vezha-backend/src'
WORK = os.environ.get('QA_WORK', '/w/canA')
MR = os.environ.get('QA_TIP_ROOT', '/t/tip') + '/scripts/dev/move-region.py'
QP = '/w/qa_purity.py'

if not os.path.isdir(WORK):
    shutil.copytree(TIP, WORK)

H = 'grpc_modes/hub_tunnels.rs'
CAN = [
    ('C01', H, 'tunnel.server_id == server_id', 'tunnel.server_id != server_id', '== to != in count_live_sessions (private)'),
    ('C02', H, 'next_remote_session.fetch_add(1,', 'next_remote_session.fetch_add(2,', 'a digit in track_remote_session'),
    ('C03', H, '(session.clone(), entry.generation)', '(session.clone(), entry.generatiom)', 'a letter in tunnel_sessions (cfg(test))'),
    ('C04', H, '.get(&server_id)\n            .map(|registration| registration.generation)', '.get(&server_ie)\n            .map(|registration| registration.generation)', 'a letter in current_generation'),
    ('C05', H, 'self.tunnel_senders.read().await\n    }\n}\n\nimpl AgentHub {\n    /// TEST ONLY (VEZHA-247): arms', 'self.tunnel_senders.reaX().await\n    }\n}\n\nimpl AgentHub {\n    /// TEST ONLY (VEZHA-247): arms', 'a letter of the read() of hold_tunnel_registry'),
    ('C06', H, '.push((step, gate.clone()))', '.push((stap, gate.clone()))', 'a letter in gate_tunnel_step'),
    ('C07', H, '*armed == step', '*armed != step', '== to != in pass_tunnel_gate'),
    ('C08', H, 'tunnel_relay\n            .stalled_closed\n            .fetch_add(1, Ordering::Relaxed)\n            + 1;', 'tunnel_relay\n            .stalled_closed\n            .fetch_add(1, Ordering::Relaxed)\n            + 2;', 'a digit in close_stalled_tunnel (the total)'),
    ('C09', H, 'its consumer did not read for the whole bound', 'its consumer did not rea for the whole bound', 'a deleted letter in the WARNING literal'),
    ('C10', H, 'timeout_ms = self.tunnel_send_timeout_ms', 'timeout_mz = self.tunnel_send_timeout_ms', 'a letter of a field name of the warning'),
    ('C11', H, '// counted once per tunnel actually removed (VEZHA-171)', '// counted once per tunnel actually removed (VEZHA-172)', 'a digit of a line comment inside a moved method'),
    ('C12', H, '/// One `warn` per tunnel', '/// One `warm` per tunnel', 'a letter of a doc comment of the moved method'),
    ('C13', H, 'did not read for the whole bound', 'did not read  for the whole bound', 'ONE more space inside the warning literal'),
    ('C14', H, '#[cfg(test)]\n    pub(crate) async fn tunnel_count', '#[cfg(tesT)]\n    pub(crate) async fn tunnel_count', 'a letter of an attribute (cfg(test)) of a moved method'),
    ('C15', H, 'Ordering::SeqCst);\n            stalled.stall.signal();', 'Ordering::SeqCsT);\n            stalled.stall.signal();', 'a letter of the memory ordering'),
    ('C16', 'grpc_modes.rs', "the stream's channel stayed full: the messages queued for it (the \\" + "\n", "the stream's channel stayed fulI: the messages queued for it (the \\" + "\n", 'CONTROL: a letter in the multi-line literal of the UNMOVED root (the file has none in the moved part)'),
    ('C17', 'grpc_modes.rs', 'pub(crate) fn admit_tunnel_out(', 'pub(crate) fn admit_tunnel_oUt(', 'CONTROL: a letter in the name of admit_tunnel_out (stays in the root)'),
]
WS = [
    ('W01', H, 'let total = self\n            .tunnel_relay', 'let  total = self\n            .tunnel_relay', 'extra space between tokens (not a canary: must be equal)'),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def chain(tree):
    a = run(['python3', QP, BEFORE, tree])[1]
    sa = re.search(r'SUMMARY qa_purity equal=(\d+) visonly=(\d+) words=(\d+) rewrap=(\d+) nonword=(\d+) other=(\d+) removed=(\d+) added=(\d+)', a)
    b = run(['python3', MR, '--src-dir', tree, 'verify-methods', '--before', BEFORE, '--after', tree, '--ignore-order', '--allow-visibility', '--loose', '--skip-unreadable'])[1]
    sb = re.search(r'differing=(\d+) changed=(\d+) removed=(\d+) added=(\d+)', b)
    c = run(['python3', MR, '--src-dir', tree, 'verify', '--before', BEFORE, '--after', tree, '--loose'])[1]
    sc = set(l for l in c.splitlines() if l.startswith('DIFF'))
    return (sa.groups() if sa else None), (sb.groups() if sb else None), sc, a, b


base = chain(WORK)
print('BASELINE A %s ; B %s ; C DIFF lines %d' % (base[0], base[1], len(base[2])))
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
    print('%s %-26s chars=%d  A(own lexer)=%s  B(verify-methods --loose)=%s  C(verify --loose)=%s  | %s' % (cid, f, changed, 'SEEN' if a_seen else 'missed', 'SEEN' if b_seen else 'missed', 'SEEN' if c_seen else 'missed', what))
cs = [r for r in rows if r[0].startswith('C')]
print('SUMMARY canaries=%d chainA=%d chainB=%d chainC=%d anyOf=%d allThree=%d' % (len(cs), sum(r[3] for r in cs), sum(r[4] for r in cs), sum(r[5] for r in cs), sum(1 for r in cs if r[3] or r[4] or r[5]), sum(1 for r in cs if r[3] and r[4] and r[5])))
