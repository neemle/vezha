import sys, os, collections
sys.path.insert(0, '/w')
import qa_purity as q

root = '/t/tip/rust-backend/crates/vezha-backend/src'
children = ['enrolment', 'nats_dispatch', 'agent_stream', 'services', 'util', 'hub_types', 'tunnel_guard', 'eviction', 'policy_probes']
names = collections.defaultdict(list)
for c in children:
    f = 'grpc_modes/%s.rs' % c
    p = os.path.join(root, f)
    if not os.path.exists(p):
        continue
    src = open(p, newline='').read()
    toks = q.lex(src)
    out = []
    q.parse(toks, 0, len(toks), '', out, f, src)
    for it in out:
        if it.scope == '' and it.kind in ('fn', 'struct', 'enum', 'const', 'type', 'static', 'trait', 'union', 'mod', 'macro_rules'):
            k = q.first_real_token(it.toks)
            vis = it.toks[k] == 'pub'
            names[it.name].append((c, 'pub' if vis else 'private', it.kind))
        if it.scope == '' and it.kind == 'use' and it.toks[q.first_real_token(it.toks)] == 'pub':
            names['use:' + ' '.join(it.toks)].append((c, 'pub use', 'use'))
dups = {n: v for n, v in names.items() if len({x[0] for x in v}) > 1}
print('names defined by the glob children:', len(names))
print('names defined by more than one glob child:', len(dups))
for n, v in dups.items():
    print('  DUP', n, v)
# the root's own top-level names
src = open(os.path.join(root, 'grpc_modes.rs'), newline='').read()
toks = q.lex(src)
out = []
q.parse(toks, 0, len(toks), '', out, 'grpc_modes.rs', src)
rootnames = {it.name for it in out if it.scope == '' and it.kind in ('fn', 'struct', 'enum', 'const', 'type', 'static', 'trait', 'union', 'mod', 'macro_rules')}
clash = {n: v for n, v in names.items() if n in rootnames}
print('root-defined names that a glob child also defines:', len(clash), clash)
