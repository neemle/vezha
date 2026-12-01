#!/usr/bin/env python3
"""anchors_f1a.py TREE: every (file, anchor) of the corpus anchor list and the root anchors of the position guard: present, and how many times."""
import re
import sys

tree = sys.argv[1]
SRC = tree + '/rust-backend/crates/vezha-backend/src/'
t = open(SRC + 'source_corpus/grpc_modes_tests.rs', encoding='utf-8').read()
pairs = re.findall(r'\(\s*"(grpc_modes[^"]*)",\s*"((?:[^"\\]|\\.)*)",?\s*\)', t)
extra = [('grpc_modes.rs', 'pub(crate) use runtime_state::GrpcRuntimeState;'), ('grpc_modes.rs', '\nuse util::*;\n'),
         ('grpc_modes.rs', 'pub(crate) use agent_hub::AgentHub;')]
seen = set()
bad = 0
rows = []
for path, anchor in pairs + extra:
    if (path, anchor) in seen:
        continue
    seen.add((path, anchor))
    anchor = anchor.replace('\\"', '"')
    text = open(SRC + path, encoding='utf-8').read()
    n = text.count(anchor)
    rows.append((path, anchor, n))
    if n != 1:
        bad += 1
for p, a, n in rows:
    print('%s %s %r' % ('OK ' if n == 1 else 'N=%d' % n, p, a))
print('anchors: %d, not exactly once: %d' % (len(rows), bad))
