#!/usr/bin/env python3
"""G1k QA: independent struct-field comparison. Own splitter on the qa_purity lexer (comments are tokens, compared byte for byte).
usage: fields_q.py BEFORE_FILE AFTER_FILE_OR_DIR NAME [NAME ...]
For every struct NAME: the attribute/doc tokens before the struct, the head up to '{', and every field (attrs, docs, name, type) in ORDER,
compared with the visibility words `pub`, `pub ( super )` removed from the start of a field."""
import sys, os
sys.path.insert(0, '/s/tools/qa-g1h')
import qa_purity as Q


def find_struct(path_list, name):
    for path in path_list:
        src = open(path, encoding='utf-8').read()
        toks = Q.lex(src)
        for i, t in enumerate(toks):
            if t[0] == 'id' and t[1] == 'struct' and i + 1 < len(toks) and toks[i + 1][1] == name:
                return path, toks, i
    return None


def body_and_head(toks, i):
    j = i
    while toks[j][1] != '{':
        j += 1
    depth = 0
    k = j
    while True:
        if toks[k][1] == '{':
            depth += 1
        elif toks[k][1] == '}':
            depth -= 1
            if depth == 0:
                break
        k += 1
    # leading attributes and docs before `struct` (and before `pub`)
    s = i
    while s > 0 and (toks[s - 1][0] == 'com' or toks[s - 1][1] in ('pub', '(', ')', 'super', 'crate')):
        s -= 1
    # attributes: walk back over `# [ ... ]`
    while s > 0 and toks[s - 1][1] == ']':
        d = 0
        m = s - 1
        while True:
            if toks[m][1] == ']':
                d += 1
            elif toks[m][1] == '[':
                d -= 1
                if d == 0:
                    break
            m -= 1
        if m > 0 and toks[m - 1][1] == '#':
            s = m - 1
        else:
            break
        while s > 0 and toks[s - 1][0] == 'com':
            s -= 1
    return s, j, k


def split_fields(body):
    fields, cur, depth = [], [], 0
    prev = None
    for t in body:
        x = t[1]
        if x in '([{':
            depth += 1
        elif x in ')]}':
            depth -= 1
        elif x == '<':
            depth += 1
        elif x == '>' and not (prev is not None and prev[1] in '-='):
            depth -= 1
        if x == ',' and depth == 0:
            fields.append(cur)
            cur = []
        else:
            cur.append(t)
        prev = t
    if cur:
        fields.append(cur)
    return fields


def strip_vis(f):
    # remove `pub`, `pub ( super )`, `pub ( crate )` after the leading attrs/docs
    out, i, lead = [], 0, True
    toks = [t[1] if t[0] != 'com' else 'COM:' + t[1] for t in f]
    res = []
    n = len(toks)
    i = 0
    while i < n:
        if toks[i] == 'pub':
            j = i + 1
            if j < n and toks[j] == '(':
                while toks[j] != ')':
                    j += 1
                j += 1
            i = j
            continue
        res.append(toks[i])
        i += 1
    return res


def vis_of(f):
    toks = [t[1] for t in f if t[0] != 'com']
    for i, x in enumerate(toks):
        if x == 'pub':
            if i + 1 < len(toks) and toks[i + 1] == '(':
                return 'pub(' + toks[i + 2] + ')'
            return 'pub'
    return 'private'


def name_of(f):
    toks = [t[1] for t in f if t[0] != 'com']
    # skip attributes
    i = 0
    while i < len(toks) and toks[i] == '#':
        d = 0
        i += 1
        while True:
            if toks[i] == '[':
                d += 1
            elif toks[i] == ']':
                d -= 1
                if d == 0:
                    i += 1
                    break
            i += 1
    if toks[i] == 'pub':
        i += 1
        if toks[i] == '(':
            while toks[i] != ')':
                i += 1
            i += 1
    return toks[i]


def files_of(p):
    if os.path.isdir(p):
        out = []
        for r, _, fs in os.walk(p):
            for f in fs:
                if f.endswith('.rs'):
                    out.append(os.path.join(r, f))
        return sorted(out)
    return [p]


before = files_of(sys.argv[1])
after = files_of(sys.argv[2])
ok = True
for name in sys.argv[3:]:
    b = find_struct(before, name)
    a = find_struct(after, name)
    if not b or not a:
        print('%s: NOT FOUND (before=%s after=%s)' % (name, bool(b), bool(a)))
        ok = False
        continue
    bs, bj, bk = body_and_head(b[1], b[2])
    as_, aj, ak = body_and_head(a[1], a[2])
    # head = attrs/docs/struct line up to `{`
    bhead = strip_vis(b[1][bs:bj + 1])
    ahead = strip_vis(a[1][as_:aj + 1])
    headeq = bhead == ahead
    bf = split_fields(b[1][bj + 1:bk])
    af = split_fields(a[1][aj + 1:ak])
    row = []
    same_all = headeq and len(bf) == len(af)
    for x, y in zip(bf, af):
        nx, ny = name_of(x), name_of(y)
        eq = strip_vis(x) == strip_vis(y)
        same_all &= eq
        row.append((nx, ny, eq, vis_of(x), vis_of(y)))
    print('%s: before %s (%d fields) after %s (%d fields); head equal=%s; all fields equal in order=%s' % (name, os.path.basename(b[0]), len(bf), os.path.basename(a[0]), len(af), headeq, same_all))
    for r in row:
        if not r[2] or r[0] != r[1] or '-v' in sys.argv:
            print('   DIFF', r)
    vc = {}
    for r in row:
        vc[(r[3], r[4])] = vc.get((r[3], r[4]), 0) + 1
    print('   visibility (before -> after): %s' % vc)
    ok &= same_all
print('RESULT', 'OK' if ok else 'MISMATCH')
