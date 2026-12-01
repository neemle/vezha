#!/usr/bin/env python3
"""production vs test-support split of the files OUTSIDE grpc_modes that use a name carried crate-wide by a root glob. usage: globs_split.py SRC"""
import sys, os, re, collections
sys.path.insert(0, '/s/tools/qa-g1h')
import qa_purity as Q

SRC = sys.argv[1]
GM = os.path.join(SRC, 'grpc_modes')
root = open(os.path.join(SRC, 'grpc_modes.rs'), encoding='utf-8').read().splitlines()
globs = []
for i, l in enumerate(root):
    m = re.match(r'^(pub\(crate\) )?use ([a-z_]+)::\*;', l)
    if m:
        globs.append(m.group(2))
idents = {}
for r, _, fs in os.walk(SRC):
    for f in fs:
        if f.endswith('.rs'):
            p = os.path.join(r, f)
            toks = Q.lex(open(p, encoding='utf-8').read())
            idents[p] = collections.Counter(t[1] for t in toks if t[0] == 'id')


def inside(p):
    return p.startswith(GM + os.sep) or p == os.path.join(SRC, 'grpc_modes.rs')


def is_test_file(p):
    b = p.replace(SRC, '')
    return any(x in b for x in ('_tests', 'tests.rs', '/tests/', 'harness', '_stub', 'fake_', 'characterization', 'source_corpus', 'qa_', 'cluster_fixture'))


tot_p, tot_t = set(), set()
for g in globs:
    p = os.path.join(GM, g + '.rs')
    if not os.path.exists(p):
        continue
    src = open(p, encoding='utf-8').read()
    toks = Q.lex(src)
    out = []
    Q.parse(toks, 0, len(toks), '', out, p, src)
    names = []
    for it in out:
        if it.scope != '' or it.kind in ('use', 'mod', 'impl', 'macro', 'inner_attr', 'dangling_comments'):
            continue
        k = Q.first_real_token(it.toks)
        if it.toks[k] == 'pub' and not (k + 1 < len(it.toks) and it.toks[k + 1] == '(' and it.toks[k + 2] == 'super'):
            names.append(it.name)
    pf, tf, ps, ts = set(), set(), 0, 0
    for n in names:
        for q, c in idents.items():
            if not inside(q) and c.get(n) and c.get('grpc_modes'):
                if is_test_file(q):
                    tf.add(q)
                    ts += c[n]
                else:
                    pf.add(q)
                    ps += c[n]
    tot_p |= pf
    tot_t |= tf
    print('%-14s crate-wide names %2d | outside production files %2d (sites %3d) | outside test-support files %2d (sites %3d)' % (g, len(names), len(pf), ps, len(tf), ts))
    print('     production files: %s' % ', '.join(sorted(os.path.relpath(x, SRC) for x in pf)))
print('DISTINCT outside production files %d, test-support files %d' % (len(tot_p), len(tot_t)))
