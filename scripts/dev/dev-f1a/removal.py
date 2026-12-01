#!/usr/bin/env python3
"""VEZHA-37 F1a: the compiler's own derivation of the crate-facing surface (independent of the token scan of surface.py).

All the explicit re-export lists F1a made (`pub(crate) use child::{..};`, `#[cfg(test)] pub(crate) use child::{..};`, of the
children that were behind a glob) are REMOVED from a copy of the tip's root, the plain `use child::*;` lines stay (the root's
children still read their names), and the copy is compiled twice:
  1. `cargo check -p vezha-backend --bin vezha-backend`            the PRODUCTION build: its errors name every name that
                                                                    production code outside `grpc_modes` reads
  2. `cargo check -p vezha-backend --bin vezha-backend --tests`    the TEST build: its errors name every name that any code
                                                                    outside `grpc_modes` reads
The names are read from the E0603 / E0432 messages and compared with the lists of the tip's root: the production names must be
exactly the unconditional lists, the test names exactly all lists. usage: removal.py TREE (a copy of the tip, laid out as
`git archive`, in the container)."""
import os
import re
import subprocess
import sys

ROOT = 'rust-backend/crates/vezha-backend/src/grpc_modes.rs'
KEEP = ('crate::', 'policy::', 'agent_frames::', 'command_waiter_guard::', 'policy_wire::')


def split_statements(text):
    """(attrs, vis, body, start, end) of every `use` statement at the start of a line"""
    out = []
    for m in re.finditer(r'(?m)^((?:#\[[^\]]*\]\s*)*)(pub(?:\([^)]*\))?\s+)?use\s+([^;]+);\n?', text):
        out.append((m.group(1), (m.group(2) or '').strip(), ' '.join(m.group(3).split()), m.start(), m.end()))
    return out


def lists_of(text):
    """{name: 'prod' | 'test'} of the explicit lists that a removal takes away"""
    names = {}
    for attrs, vis, body, _, _ in split_statements(text):
        if not vis or body.endswith('*') or body.startswith(KEEP):
            continue
        m = re.fullmatch(r'([a-z_]+)::(\{[^{}]*\}|[A-Za-z_][A-Za-z0-9_]*)', body)
        if not m:
            continue
        inner = m.group(2)
        items = [x.strip() for x in inner.strip('{}').split(',') if x.strip()]
        for n in items:
            names[n] = 'test' if 'cfg(test)' in attrs.replace(' ', '') else 'prod'
    return names


def check(tree, extra):
    cmd = 'cargo check -p vezha-backend --locked --bin vezha-backend ' + extra
    p = subprocess.run(cmd, shell=True, cwd=os.path.join(tree, 'rust-backend'), capture_output=True, text=True)
    out = p.stdout + p.stderr
    # a name that the plain glob still carries is a private import: E0603; a name no longer imported at all (a cfg(test)
    # re-export with no glob behind it) is unresolved: E0432 (`use crate::grpc_modes::NAME`) or E0425 / E0412 / E0433
    # (`crate::grpc_modes::NAME` in a path)
    names = set(re.findall(r'error\[E0603\]: [^`\n]*`([A-Za-z0-9_]+)` is private', out))
    for head in re.findall(r'^error\[E0432\]: unresolved imports? ([^\n]*)', out, flags=re.M):
        names |= set(re.findall(r'`(?:crate::)?grpc_modes::([A-Za-z0-9_]+)`', head))
    for found in re.findall(r'(?:cannot find [a-z ]+|failed to resolve: could not find) `([A-Za-z0-9_]+)` in (?:module )?`(?:crate::)?grpc_modes`', out):
        names.add(found)
    for found in re.findall(r'no `([A-Za-z0-9_]+)` in `grpc_modes`', out):
        names.add(found)
    return p.returncode, names, out


def main(argv):
    tree = argv[1]
    path = os.path.join(tree, ROOT)
    original = open(path, encoding='utf-8', newline='').read()
    expected = lists_of(original)
    text = original
    for attrs, vis, body, start, end in reversed(split_statements(original)):
        if not vis or body.endswith('*') or body.startswith(KEEP):
            continue
        if re.fullmatch(r'([a-z_]+)::(\{[^{}]*\}|[A-Za-z_][A-Za-z0-9_]*)', body):
            text = text[:start] + text[end:]
    # the `#[cfg(not(test))] use cleanup::StreamCleanup;` beside the removed test list stays as it is
    open(path, 'w', encoding='utf-8', newline='').write(text)
    os.utime(path, None)
    try:
        rc1, prod_names, out1 = check(tree, '')
        rc2, all_names, out2 = check(tree, '--tests')
    finally:
        open(path, 'w', encoding='utf-8', newline='').write(original)
        os.utime(path, None)
    print('lists in the tip: %d names (%d production, %d test)' % (
        len(expected), sum(1 for v in expected.values() if v == 'prod'), sum(1 for v in expected.values() if v == 'test')))
    print('PRODUCTION build without the lists: rc=%d, %d names named by the compiler' % (rc1, len(prod_names)))
    print('TEST build without the lists:       rc=%d, %d names named by the compiler' % (rc2, len(all_names)))
    prod_expected = {n for n, v in expected.items() if v == 'prod'}
    test_expected = set(expected)
    bad = 0
    for what, got, want in (('production', prod_names, prod_expected), ('test', all_names, test_expected)):
        if got != want:
            bad += 1
            print('%s: compiler-only %s; list-only %s' % (what, sorted(got - want), sorted(want - got)))
    print('compiler derivation %s the lists' % ('EQUALS' if not bad else 'DIFFERS FROM'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
