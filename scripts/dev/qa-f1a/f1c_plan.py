#!/usr/bin/env python3
"""f1c_plan.py TREE PROXY.tsv: group the children by dependency, count the nested files under each child."""
import os
import re
import sys

tree, tsv = sys.argv[1], sys.argv[2]
GM = os.path.join(tree, 'rust-backend/crates/vezha-backend/src/grpc_modes')
rows = [l.rstrip('\n').split('\t') for l in open(tsv)][1:]
nested = {}
for child_dir in sorted(os.listdir(GM)):
    p = os.path.join(GM, child_dir)
    if os.path.isdir(p):
        n_all = n_glob = 0
        for dp, _, fs in os.walk(p):
            for f in fs:
                if f.endswith('.rs'):
                    n_all += 1
                    if re.search(r'^\s*use\s+super::\*;', open(os.path.join(dp, f), encoding='utf-8').read(), re.M):
                        n_glob += 1
        nested[child_dir] = (n_all, n_glob)
buckets = [(0, 0, 'no glob'), (1, 10, '1-10'), (11, 20, '11-20'), (21, 30, '21-30'), (31, 99, '31+')]
print('| bucket | production | test | children |')
for lo, hi, name in buckets:
    prod, test = [], []
    for child, kind, n, names in rows:
        k = 0 if n == 'no-glob' else int(n)
        if lo <= k <= hi:
            (prod if kind == 'production' else test).append('%s(%s%s)' % (child, k if n != 'no-glob' else '-', ',n%d' % nested[child][1] if child in nested and nested[child][1] else ''))
    print('| %s | %d | %d | production: %s ; test: %s |' % (name, len(prod), len(test), ' '.join(prod), ' '.join(test)))
tot_nested = sum(g for _, g in nested.values())
print('nested files with `use super::*;` (under child directories):', tot_nested)
print('directories with nested glob files:', {k: v for k, v in nested.items() if v[1]})
