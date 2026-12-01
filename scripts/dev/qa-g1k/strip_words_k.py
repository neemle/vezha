#!/usr/bin/env python3
"""strip_words.py BEFORE_SRC AFTER_SRC TARGET_SRC CATEGORY[,CATEGORY..]

Removes, in TARGET_SRC (a copy of AFTER_SRC), the visibility words the cut INSERTED (found by the same token diff as
qa_purity.py) of the given categories (item / field / method): what the compiler then says about the tree
is the list of the words that are NEEDED (E0603 / E0616 / E0624 / E0451 / cannot find ...)."""
import sys, os, re
sys.path.insert(0, '/s/tools/qa-g1h')
import qa_purity as q
from collections import defaultdict

before_src, after_src, target_src, cats = sys.argv[1:5]
cats = set(cats.split(','))
only = set(sys.argv[5].split(',')) if len(sys.argv) > 5 else None
before, bt = q.load(before_src)
after, at = q.load(after_src)
bc = defaultdict(list)
for it in before:
    bc[q.canon(it)].append(it)
ac = defaultdict(list)
for it in after:
    ac[q.canon(it)].append(it)
rest_b, rest_a = [], []
for key in set(bc) | set(ac):
    x, y = bc.get(key, []), ac.get(key, [])
    m = min(len(x), len(y))
    rest_b += x[m:]
    rest_a += y[m:]
by = defaultdict(list)
for it in rest_a:
    by[(it.scope, it.kind, it.name)].append(it)
cuts = defaultdict(list)
n = 0
listing = []
for it in rest_b:
    cands = by.get((it.scope, it.kind, it.name), [])
    for c in cands:
        if q.strip_vis(c.toks, True) == q.strip_vis(it.toks, True) and c.lead == it.lead and c.trail == it.trail:
            ins, other = q.vis_inserts(it.toks, c.toks)
            frt = q.first_real_token(c.toks)
            for j1, j2, w, ctx in ins:
                if j1 == frt:
                    cat = 'method' if '|impl' in c.scope else 'item'
                else:
                    cat = 'field'
                if cat in cats and (only is None or ('%s.%s' % (c.name, ctx.split()[0])) in only):
                    s0 = c.offs[j1][0]
                    e0 = c.offs[j2 - 1][1]
                    cuts[c.file].append((s0, e0))
                    owner = (c.scope.split('|impl ')[-1].replace('impl ', '') + '::' if '|impl' in c.scope else '') + c.name
                    listing.append((cat, c.file, owner, ctx))
                    n += 1
            break
for f, lst in cuts.items():
    p = os.path.join(target_src, f)
    s = open(p, encoding='utf-8', newline='').read()
    for s0, e0 in sorted(set(lst), reverse=True):
        e1 = e0
        while e1 < len(s) and s[e1] in ' \t':
            e1 += 1
        s = s[:s0] + s[e1:]
    open(p, 'w', encoding='utf-8', newline='').write(s)
print('removed %d words of %s' % (n, sorted(cats)))
for l in listing:
    print('REMOVED', *l)
