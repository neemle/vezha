#!/usr/bin/env python3
"""G1h QA: one-character canaries in the moved code; every one must be seen by the chain.
chain A = qa_purity.py (own lexer), chain B = move-region.py verify-methods --loose (whole tree), chain C = move-region.py verify --loose."""
import os, shutil, subprocess, sys, re

BEFORE = '/t/main/rust-backend/crates/vezha-backend/src'
TIP = '/t/tip/rust-backend/crates/vezha-backend/src'
WORK = '/w/canJ'
MR = '/s/move-region.py'
QP = '/s/qa_purity.py'

if not os.path.isdir(WORK):
    shutil.copytree(TIP, WORK)

CAN = [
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
# whitespace-only (must NOT be seen): a blank line and a space between tokens in a moved method body
WS = [
    ('W01', 'grpc_modes/hub_publish.rs', 'let millis = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);', 'let  millis = u64::try_from( bound.as_millis() ).unwrap_or(u64::MAX);', 'extra spaces between tokens (not a canary: must be equal)'),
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
print('SUMMARY canaries=%d chainA=%d chainB=%d chainC=%d anyOf=%d' % (len([r for r in rows if r[0].startswith('C')]),
      len([r for r in rows if r[0].startswith('C') and r[3]]), len([r for r in rows if r[0].startswith('C') and r[4]]), len([r for r in rows if r[0].startswith('C') and r[5]]),
      len([r for r in rows if r[0].startswith('C') and (r[3] or r[4] or r[5])])))
