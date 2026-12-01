#!/usr/bin/env python3
"""G1k QA: every corpus anchor of the two new files and of the root, removed (a letter changed) and duplicated (a comment line with the
anchor appended to the end of the file): the corpus test must go red. Uses the built test binary of /w/p (the corpus tests read the sources
at run time). usage: anchors_q.py EXE"""
import re, subprocess, sys, os

EXE = sys.argv[1]
TREE = '/w/p'
SNAP = '/t/mq'
S = 'rust-backend/crates/vezha-backend/src/'
T = open(os.path.join(SNAP, S, 'source_corpus/grpc_modes_tests.rs'), encoding='utf-8').read()
pairs = []
for m in re.finditer(r'\(\s*"(grpc_modes(?:/agent_hub|/runtime_state)?\.rs)",\s*"((?:[^"\\]|\\.)*)",?\s*\)', T):
    f, a = m.group(1), m.group(2)
    if f in ('grpc_modes/agent_hub.rs', 'grpc_modes/runtime_state.rs') or (f == 'grpc_modes.rs' and ('use runtime_state' in a or 'use agent_hub' in a)):
        pairs.append((f, a.encode().decode('unicode_escape')))
seen = []
for p in pairs:
    if p not in seen:
        seen.append(p)
pairs = seen
print('anchors found: %d' % len(pairs))
FILT = ['the_corpus_holds_the_code_the_scans_look_for', 'the_production_text_cuts_every_file_at_its_own_first_test_module']


ENV = dict(os.environ, CARGO_TARGET_DIR='/target/r8g1kq-p', CARGO_HOME='/cargo-home', CARGO_NET_OFFLINE='true')


def run():
    # the corpus is baked into the test binary (include_str!): rebuild after every edit, then run the binary
    b = subprocess.run('cargo test -p vezha-backend --bin vezha-backend --locked --offline --no-run 2>&1', shell=True, cwd=TREE + '/rust-backend', env=ENV, capture_output=True, text=True)
    m = re.search(r'Executable unittests src/main.rs \((.*?)\)', b.stdout)
    if b.returncode != 0 or not m:
        return 101, ['COMPILE ERROR'], b.stdout
    exe = m.group(1)
    p = subprocess.run([exe, '--test-threads', '4'] + FILT, cwd=TREE + '/rust-backend', capture_output=True, text=True)
    return p.returncode, re.findall(r'^test (\S+) \.\.\. FAILED', p.stdout, re.M), p.stdout


rc, failed, out = run()
print('unplanted: rc=%d failed=%s' % (rc, failed))
res = {'removed': 0, 'duplicated': 0}
for f, a in pairs:
    path = os.path.join(TREE, S, f)
    snap = os.path.join(SNAP, S, f)
    orig = open(snap, encoding='utf-8', newline='').read()
    n = orig.count(a)
    # removal: change the first character of every occurrence's second char
    mut = orig.replace(a, a[0] + '#' + a[1:]) if n else orig
    open(path, 'w', encoding='utf-8', newline='').write(mut)
    rc1, fl1, _ = run()
    # duplication: the anchor in a comment at the very end of the file
    open(path, 'w', encoding='utf-8', newline='').write('// ' + a + '\n' + orig)
    rc2, fl2, _ = run()
    open(path, 'w', encoding='utf-8', newline='').write(orig)
    res['removed'] += rc1 != 0
    res['duplicated'] += rc2 != 0
    print('%-30s %-62s occurrences=%d  removed->%s  duplicated->%s' % (f, a[:60], n, 'RED' if rc1 else 'green(!)', 'RED' if rc2 else 'green'))
print('SUMMARY pairs=%d removal red=%d duplication red=%d' % (len(pairs), res['removed'], res['duplicated']))
rc, failed, out = run()
print('restored: rc=%d failed=%s' % (rc, failed))
