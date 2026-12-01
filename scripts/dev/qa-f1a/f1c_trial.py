#!/usr/bin/env python3
"""F1c trial (a throw-away copy, nothing committed): replace `use super::*;` of the given children of grpc_modes by explicit
`use super::{..};` lists derived from the compiler (round: `cargo check` of the production cfg and of the test cfg, the
unresolved names of the target files read from the JSON diagnostics, added, repeat until both are clean).
usage: f1c_trial.py TREE LOG child [child ...]   (TREE: the copy; LOG: where the rounds are written)"""
import json
import os
import re
import subprocess
import sys
import time

tree, logpath = sys.argv[1], sys.argv[2]
children = sys.argv[3:]
SRC = 'rust-backend/crates/vezha-backend/src/grpc_modes'
base = os.path.join(tree, SRC)
cwd = os.path.join(tree, 'rust-backend')
log = open(logpath, 'w')


def say(*a):
    s = ' '.join(str(x) for x in a)
    print(s)
    log.write(s + '\n')
    log.flush()


GLOB = re.compile(r'^use super::\*;\s*$', re.M)
orig = {}
need = {}      # file -> {name: seen_in_prod}
nested_need = {}  # nested file -> {name: ...}
files = {}


def path_of(child):
    return os.path.join(base, child + '.rs')


DIRECT = os.environ.get('F1C_DIRECT') == '1'


def _flatten(t, prefix, out):
    t = t.strip()
    if not t:
        return
    if '{' in t:
        o, c = t.index('{'), t.rindex('}')
        pre = t[:o].strip().rstrip(':').strip()
        newp = (prefix + '::' + pre).strip(':') if pre else prefix
        depth, start, inner = 0, 0, t[o + 1:c]
        for i, ch in enumerate(inner):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            elif ch == ',' and depth == 0:
                _flatten(inner[start:i], newp, out)
                start = i + 1
        _flatten(inner[start:], newp, out)
        return
    out.append((prefix + '::' + t).strip(':'))


def root_map():
    """alias -> `path [as alias]` of every plain or pub(crate) `use` of the root (the std, third-party and crate names)"""
    text = open(os.path.join(base, '..', 'grpc_modes.rs'), encoding='utf-8').read()
    text = '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('//'))
    m = {}
    for st in re.finditer(r'(?:^|\n)\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]*);', text):
        leafs = []
        _flatten(st.group(1), '', leafs)
        for leaf in leafs:
            last = leaf.split('::')[-1].strip()
            if last in ('*', 'self') or '::*' in leaf:
                continue
            alias = last.split(' as ')[1].strip() if ' as ' in last else last
            # a root-relative path (`agent_hub::AgentHub`, a child of the root) is a sibling's name: `super::Name`
            if os.path.exists(os.path.join(base, leaf.split('::')[0] + '.rs')) or os.path.isdir(os.path.join(base, leaf.split('::')[0])):
                continue
            m[alias] = leaf
    return m


ROOTMAP = root_map() if DIRECT else {}


def render(names_prod, names_test, mod):
    out = []
    for cfg, names in (('', names_prod), ('#[cfg(test)]\n', names_test)):
        sibling = []
        for n in sorted(names):
            if n in ROOTMAP:
                out.append('%suse %s;' % (cfg, ROOTMAP[n]))
            else:
                sibling.append(n)
        if sibling:
            out.append('%suse %s::{%s};' % (cfg, mod, ', '.join(sibling)))
    return '\n'.join(out)


def write_all():
    for child in children:
        p = path_of(child)
        text = orig[p]
        prod = {n for n, s in need.get(p, {}).items() if s}
        test = {n for n, s in need.get(p, {}).items() if not s}
        text = GLOB.sub(lambda m: render(prod, test, 'super') if (prod or test) else '// F1C: no names needed', text, count=1)
        open(p, 'w', encoding='utf-8', newline='').write(text)
        os.utime(p, None)
    for p, d in nested_need.items():
        text = orig[p]
        prod = {n for n, s in d.items() if s}
        test = {n for n, s in d.items() if not s}
        add = render(prod, test, 'crate::grpc_modes')
        text = GLOB.sub(lambda m: m.group(0) + '\n' + add, text, count=1)
        open(p, 'w', encoding='utf-8', newline='').write(text)
        os.utime(p, None)


def check(cfg):
    args = ['cargo', 'check', '-p', 'vezha-backend', '--locked', '--offline', '--message-format=json']
    args += ['--bin', 'vezha-backend'] if cfg == 'prod' else ['--tests']
    t = time.time()
    p = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return p.stdout, time.time() - t


def name_of(msg):
    m = re.search(r'`([^`]+)`', msg)
    return m.group(1) if m else None


UNRES = ('E0425', 'E0412', 'E0433', 'E0405', 'E0422', 'E0423', 'E0574', 'E0531', 'E0532', 'E0434')


def harvest(out, cfg):
    found = {}   # file -> set(names)
    other = []
    warn = []
    for line in out.split('\n'):
        if not line.startswith('{'):
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        m = d.get('message')
        if not m:
            continue
        sp = [s for s in m.get('spans', []) if s.get('is_primary')]
        if not sp:
            continue
        f = sp[0]['file_name']
        if 'vezha-backend/src/grpc_modes' not in f:
            continue
        code = (m.get('code') or {}).get('code')
        text = m['message']
        if m['level'] == 'error':
            nm = None
            if code in UNRES or (code is None and text.startswith('cannot find macro')):
                nm = name_of(text)
            elif code == 'E0599':
                for ch in m.get('children', []):
                    for s in ch.get('spans', []):
                        r = s.get('suggested_replacement')
                        if r and r.startswith('use '):
                            nm = r.strip().rstrip(';').split('::')[-1]
            if nm:
                found.setdefault(f, set()).add(nm.split('::')[0])
            else:
                other.append((f, code, text[:100]))
        elif m['level'] == 'warning' and ('unused import' in text):
            warn.append((f, text[:100]))
    return found, other, warn


for child in children:
    p = path_of(child)
    orig[p] = open(p, encoding='utf-8', newline='').read()
    assert GLOB.search(orig[p]), child + ' has no `use super::*;` line'
    need[p] = {}
say('children:', children)
rounds = 0
total_time = 0
while True:
    rounds += 1
    write_all()
    changed = False
    res = {}
    for cfg in ('prod', 'test'):
        out, secs = check(cfg)
        total_time += secs
        found, other, warn = harvest(out, cfg)
        res[cfg] = (found, other, warn)
        say('round %d %s: %.0fs, unresolved-name diagnostics in %d file(s), other errors %d, unused-import warnings %d' % (rounds, cfg, secs, len(found), len(other), len(warn)))
    for cfg in ('prod', 'test'):
        found, other, warn = res[cfg]
        for f, names in found.items():
            fp = os.path.join(cwd, f)
            if fp in need:
                target = need[fp]
            else:
                # a nested file of a child (a test file under grpc_modes/<child>/)
                if fp not in nested_need:
                    orig[fp] = open(fp, encoding='utf-8', newline='').read()
                    nested_need[fp] = {}
                target = nested_need[fp]
            for n in names:
                seen_prod = cfg == 'prod'
                if n not in target:
                    target[n] = seen_prod
                    changed = True
                elif seen_prod and not target[n]:
                    target[n] = True
                    changed = True
        for f, c, t in res[cfg][1]:
            say('   other error (%s): %s %s %s' % (cfg, os.path.basename(f), c, t))
        for f, t in warn:
            say('   warning (%s): %s %s' % (cfg, os.path.basename(f), t))
    if not changed:
        break
    if rounds >= 12:
        say('STOP: 12 rounds')
        break
say('rounds: %d, total check time %.0fs' % (rounds, total_time))
for child in children:
    p = path_of(child)
    prod = sorted(n for n, s in need[p].items() if s)
    test = sorted(n for n, s in need[p].items() if not s)
    say('RESULT %s: %d names (%d production, %d test-only): %s | test: %s' % (child, len(need[p]), len(prod), len(test), ' '.join(prod), ' '.join(test)))
for p, d in nested_need.items():
    say('NESTED %s: %d names: %s' % (os.path.relpath(p, base), len(d), ' '.join(sorted(d))))
