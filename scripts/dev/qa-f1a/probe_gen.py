#!/usr/bin/env python3
"""F1a QA: an independent surface probe. Collect every identifier token of the root and of the non-test children of
grpc_modes in the given trees (union), write the names list; --write puts src/f1a_probe.rs (one
`use crate::grpc_modes::NAME as _;` per name, line n+HEADER is name n) into a tree and declares the module.
usage: probe_gen.py OUT_NAMES TREE [TREE ...]
       probe_gen.py --write NAMES TREE"""
import os
import re
import sys

KW = set('as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while async await dyn abstract become box do final macro override priv typeof unsized virtual yield try gen union macro_rules'.split())
SRC = 'rust-backend/crates/vezha-backend/src'


def files(tree):
    out = [os.path.join(tree, SRC, 'grpc_modes.rs')]
    d = os.path.join(tree, SRC, 'grpc_modes')
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        if f.endswith('.rs') and not f.endswith('_tests.rs'):
            out.append(p)
    return out


def idents(tree):
    names = set()
    for p in files(tree):
        text = open(p, encoding='utf-8').read()
        for m in re.finditer(r'\b[A-Za-z_][A-Za-z0-9_]*\b', text):
            n = m.group(0)
            if n not in KW and n != '_':
                names.add(n)
    return names


if sys.argv[1] == '--write':
    names = [l.strip() for l in open(sys.argv[2]) if l.strip()]
    tree = sys.argv[3]
    srcdir = os.path.join(tree, SRC)
    header = ['#![allow(unused_imports, dead_code)]', '// F1a QA probe: line N+4 is name N', '', '']
    lines = header + ['use crate::grpc_modes::%s as _;' % n for n in names]
    open(os.path.join(srcdir, 'f1a_probe.rs'), 'w').write('\n'.join(lines) + '\n')
    mp = os.path.join(srcdir, 'main.rs')
    t = open(mp, encoding='utf-8').read()
    if 'mod f1a_probe;' not in t:
        t = t.replace('mod grpc_modes;', 'mod grpc_modes;\nmod f1a_probe;', 1)
        open(mp, 'w', encoding='utf-8').write(t)
    print('wrote', len(names), 'names')
else:
    out = sys.argv[1]
    names = set()
    for tree in sys.argv[2:]:
        names |= idents(tree)
    open(out, 'w').write('\n'.join(sorted(names)) + '\n')
    print(len(names), 'names')
