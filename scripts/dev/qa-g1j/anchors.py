#!/usr/bin/env python3
"""G1j QA: every (file, anchor) pair of `the_corpus_holds_the_code_the_scans_look_for`: how many times does the anchor occur in its file's
production text, and in how many OTHER production files of the grpc_modes tree?  (an anchor that is a substring of another definition,
or that also stands in a second file, would stay green when the code it names is removed)"""
import re, os, sys

SRC = '/t/tip/rust-backend/crates/vezha-backend/src/'
t = open(SRC + 'source_corpus/grpc_modes_tests.rs').read()
start = t.index('fn the_corpus_holds_the_code_the_scans_look_for')
end = t.index('\n    ] {', start)
body = t[start:end]
pairs = re.findall(r'\(\s*"(grpc_modes[^"]*\.rs)",\s*"((?:[^"\\]|\\.)*)",?\s*\)', body)
files = {}
for root, _, names in os.walk(SRC + 'grpc_modes'):
    for n in names:
        if n.endswith('.rs'):
            p = os.path.join(root, n)
            files[os.path.relpath(p, SRC).replace('\\', '/')] = open(p, encoding='utf-8').read()
files['grpc_modes.rs'] = open(SRC + 'grpc_modes.rs', encoding='utf-8').read()


def production(txt):
    m = re.search(r'^#\[cfg\(test\)\]\s*\n\s*(pub(\([a-z]+\))? )?mod \w+', txt, re.M)
    return txt[:m.start()] if m else txt


prod = {k: production(v) for k, v in files.items()}
bad = 0
rows = []
for path, anchor in pairs:
    a = anchor.replace('\\"', '"')
    here = prod[path].count(a) if path in prod else -1
    others = [k for k, v in prod.items() if k != path and a in v]
    ok = here == 1 and not others
    rows.append((path, a, here, others, ok))
    bad += not ok
print('anchors: %d, not unique or not found: %d' % (len(rows), bad))
for r in rows:
    if not r[4] or '--all' in sys.argv:
        print('%-34s %-60s here=%d others=%s %s' % (r[0], r[1][:60], r[2], r[3], 'OK' if r[4] else 'CHECK'))
