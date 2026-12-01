#!/usr/bin/env python3
"""G1k QA: the end state of grpc_modes. For each glob of the root: the names it carries (by the visibility of the item), the files that
refer to each name (token level, comments and strings excluded), split in OUTSIDE grpc_modes (reached as crate::grpc_modes::NAME, so through
the glob) and INSIDE (children reading the root's namespace through `use super::*;` or a path). usage: globs_k.py SRC_DIR"""
import sys, os, re, collections
sys.path.insert(0, '/s/tools/qa-g1h')
import qa_purity as Q

SRC = sys.argv[1]
GM = os.path.join(SRC, 'grpc_modes')
root_src = open(os.path.join(SRC, 'grpc_modes.rs'), encoding='utf-8').read()
GLOBS = []
for line_no, line in enumerate(root_src.splitlines()):
    m = re.match(r'^(#\[cfg\(test\)\]\s*)?(pub\(crate\) )?use ([a-z_]+)::\*;', line)
    if m:
        GLOBS.append((m.group(3), 'pub(crate)' if m.group(2) else 'private'))
# a cfg(test) glob sits on the previous line
prev = None
for i, line in enumerate(root_src.splitlines()):
    m = re.match(r'^(pub\(crate\) )?use ([a-z_]+)::\*;', line)
    if m and i > 0 and root_src.splitlines()[i - 1].strip() == '#[cfg(test)]':
        GLOBS = [(n, v + ' +cfg(test)') if n == m.group(2) else (n, v) for n, v in GLOBS]


def vis_of(it):
    t = it.toks
    k = Q.first_real_token(t)
    if k < len(t) and t[k] == 'pub':
        if k + 1 < len(t) and t[k + 1] == '(':
            return 'pub(' + t[k + 2] + ')'
        return 'pub'
    # first_real_token returns the index after attributes
    return 'private'


def cfg_test(it):
    k = Q.first_real_token(it.toks)
    return 'cfg ( test )' in ' '.join(it.toks[:k])


def module_file(name):
    for p in (os.path.join(GM, name + '.rs'), os.path.join(GM, name, 'mod.rs')):
        if os.path.exists(p):
            return p


# index every .rs file of the crate: identifier set per file
idents = {}
for r, _, fs in os.walk(SRC):
    for f in fs:
        if f.endswith('.rs'):
            p = os.path.join(r, f)
            toks = Q.lex(open(p, encoding='utf-8').read())
            c = collections.Counter(t[1] for t in toks if t[0] == 'id')
            idents[p] = c


def inside(p):
    return p.startswith(GM + os.sep) or p == os.path.join(SRC, 'grpc_modes.rs')


rows = []
tot = collections.Counter()
for name, gv in GLOBS:
    p = module_file(name)
    src = open(p, encoding='utf-8').read()
    toks = Q.lex(src)
    out = []
    Q.parse(toks, 0, len(toks), '', out, p, src)
    names = {}
    for it in out:
        if it.scope != '' or it.kind in ('use', 'mod', 'impl', 'macro', 'inner_attr', 'dangling_comments'):
            continue
        v = vis_of(it)
        names[it.name] = (it.kind, v, cfg_test(it))
    # pub(crate) uses inside the module that re-export (e.g. pub(crate) use x::*): ignored here
    carried_crate = [n for n, (k, v, c) in names.items() if v in ('pub', 'pub(crate)')]
    carried_root = [n for n, (k, v, c) in names.items() if v in ('pub', 'pub(crate)', 'pub(super)')]
    outside_names = {}
    inside_names = {}
    for n in carried_root:
        o_files = [q for q, c in idents.items() if not inside(q) and c.get(n) and c.get('grpc_modes')]
        i_files = [q for q, c in idents.items() if inside(q) and q != p and c.get(n)]
        o_cnt = sum(idents[q][n] for q in o_files)
        i_cnt = sum(idents[q][n] for q in i_files)
        outside_names[n] = (len(o_files), o_cnt)
        inside_names[n] = (len(i_files), i_cnt)
    used_out = [n for n in carried_crate if outside_names[n][0] > 0]
    used_in_only = [n for n in carried_root if outside_names[n][0] == 0 and inside_names[n][0] > 0]
    unused = [n for n in carried_root if outside_names[n][0] == 0 and inside_names[n][0] == 0]
    rows.append((name, gv, len(names), len(carried_crate), len(carried_root), len(used_out),
                 sum(outside_names[n][1] for n in used_out), sum(outside_names[n][0] for n in used_out),
                 len(used_in_only), sum(inside_names[n][1] for n in carried_root), unused,
                 {n: outside_names[n] for n in used_out}, os.path.getsize(p), src.count('\n')))
print('%-16s %-22s %5s %7s %7s | %7s %6s %6s | %7s %8s | %s' % ('glob', 'form', 'items', 'crate', 'root+', 'used-by', 'sites', 'files', 'inside', 'in-sites', 'unused-names'))
for r in rows:
    print('%-16s %-22s %5d %7d %7d | %7d %6d %6d | %7d %8d | %s' % (r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], ','.join(r[10])))
    tot['items'] += r[2]
    tot['crate'] += r[3]
    tot['out_names'] += r[5]
    tot['out_sites'] += r[6]
print('TOTAL items %d, carried crate-wide %d, names used outside grpc_modes %d, sites %d' % (tot['items'], tot['crate'], tot['out_names'], tot['out_sites']))
print()
for r in rows:
    if r[11]:
        print('OUTSIDE-USED via %s: %s' % (r[0], ', '.join('%s(%df,%ds)' % (n, f, s) for n, (f, s) in sorted(r[11].items()))))
