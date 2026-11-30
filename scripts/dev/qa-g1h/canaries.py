#!/usr/bin/env python3
"""G1h QA: one-character canaries in the moved code; every one must be seen by the chain.
chain A = qa_purity.py (own lexer), chain B = move-region.py verify-methods --loose (whole tree), chain C = move-region.py verify --loose."""
import os, shutil, subprocess, sys, re

BEFORE = '/t/main/rust-backend/crates/vezha-backend/src'
TIP = '/t/tip/rust-backend/crates/vezha-backend/src'
WORK = '/w/canA'
MR = '/t/tip/scripts/dev/move-region.py'
QP = '/w/qa_purity.py'

if not os.path.isdir(WORK):
    shutil.copytree(TIP, WORK)

CAN = [
    # id, file, old, new, what
    ('C01', 'grpc_modes/hub_commands.rs', 'if *expected == from_server_id =>', 'if *expected != from_server_id =>', '== to != in deliver_command_result'),
    ('C02', 'grpc_modes/hub_ingest.rs', '.is_none_or(|current| current.generation != generation)', '.is_none_or(|current| current.generation == generation)', '!= to == in an ingest gate'),
    ('C03', 'grpc_modes/eviction.rs', 'if times.len() >= self.max {', 'if times.len() > self.max {', '>= to > in EvictionLog::admit'),
    ('C04', 'grpc_modes/eviction.rs', 'streams.retain(|stream| stream.generation != generation);', 'streams.retain(|stream| stream.generation == generation);', '!= to == in EvictionLog::settle_refused'),
    ('C05', 'grpc_modes/hub_commands.rs', 'its channel full for the whole bound (the \\\n', 'its channel full for the whole bound (thee \\\n', 'a letter inside the multi-line string of evict_stuck_stream (line 1)'),
    ('C06', 'grpc_modes/hub_commands.rs', '\\\n             agent answers the transport', '\\\n            agent answers the transport', 'one leading space of the continuation line of the same literal'),
    ('C07', 'grpc_modes/hub_types.rs', 'wedged or down); \\\n', 'wedged or down);\\\n', 'the space before the backslash of the PublishGate::run literal'),
    ('C08', 'grpc_modes/hub_types.rs', '\\\n             it is dropped and these', '\\\n              it is dropped and these', 'one more leading space on the continuation line of the same literal'),
    ('C09', 'grpc_modes/hub_publish.rs', '"telemetry to Redis",', '"telemetry to Redis ",', 'a space inside the what-literal of publish_to_redis_bounded'),
    ('C10', 'grpc_modes/tunnel_guard.rs', 'TunnelGuard dropped outside a tokio runtime; entry not removed', 'TunnelGuard dropped outside a tokio runtime; entry not removed.', 'a dot in the Drop warning of TunnelGuard'),
    ('C11', 'grpc_modes.rs', 'the stream\'s channel stayed full', 'the stream\'s channel stayed fulI', 'an L to an i in a literal of the UNMOVED root (multi-line)'),
    ('C12', 'grpc_modes/hub_commands.rs', '/// The outbound sender of the stream', '/// The outbound sender of the Stream', 'a doc comment of a moved method'),
    ('C13', 'grpc_modes/hub_types.rs', 'const NATS_SESSIONS_PER_SERVER_MAX: usize = ', 'const NATS_SESSIONS_PER_SERVER_MAX: usize = 1', 'a digit appended to a moved constant'),
    ('C14', 'grpc_modes/hub_ingest.rs', '*g == generation', '*g != generation', '== to != in a hub_ingest method (first of two: guarded by a count of 1 below)'),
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
    if n != 1 and cid != 'C14':
        print(cid, 'REFUSED: %d occurrences of the old text' % n)
        continue
    if cid == 'C14':
        mut = orig.replace(old, new, 1)
    else:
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
