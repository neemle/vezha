#!/usr/bin/env python3
"""F1c sizing: for each child module of the root of grpc_modes, the names it can only get from the root namespace through
`use super::*;` (a token-level proxy: an identifier of the child, not preceded by `.` or `::`, that is a name of the root
namespace and not defined in the child). usage: f1c_proxy.py TREE [OUT.tsv]"""
import os
import re
import sys

tree = sys.argv[1]
SRC = os.path.join(tree, 'rust-backend/crates/vezha-backend/src')
root_text = open(os.path.join(SRC, 'grpc_modes.rs'), encoding='utf-8').read()
GM = os.path.join(SRC, 'grpc_modes')


def strip_comments(text):
    out = []
    in_block = 0
    for line in text.split('\n'):
        s = line.lstrip()
        if s.startswith('//'):
            continue
        out.append(line)
    t = '\n'.join(out)
    t = re.sub(r'/\*.*?\*/', ' ', t, flags=re.S)
    return t


def flatten(tree_text, prefix, out):
    t = tree_text.strip()
    if not t:
        return
    if '{' in t:
        o = t.index('{')
        c = t.rindex('}')
        pre = t[:o].strip().rstrip(':').strip()
        newp = (prefix + '::' + pre).strip(':') if pre else prefix
        depth, start, inner = 0, 0, t[o + 1:c]
        for i, ch in enumerate(inner):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            elif ch == ',' and depth == 0:
                flatten(inner[start:i], newp, out)
                start = i + 1
        flatten(inner[start:], newp, out)
        return
    out.append((prefix + '::' + t).strip(':'))


def use_names(text):
    """the names (and glob paths) every `use` statement of the root brings in"""
    names, globs = set(), []
    body = strip_comments(text)
    for m in re.finditer(r'(?:^|\n)\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]*);', body):
        leafs = []
        flatten(m.group(2), '', leafs)
        for leaf in leafs:
            last = leaf.split('::')[-1].strip()
            if last == '*':
                globs.append(leaf[:-3].strip(':'))
            elif ' as ' in last:
                names.add(last.split(' as ')[1].strip())
            elif last == 'self':
                names.add(leaf.split('::')[-2].strip())
            else:
                names.add(last)
    return names, globs


ITEM = re.compile(r'^(pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern\s+"C")\s+)*(fn|struct|enum|trait|type|const|static|union|mod)\s+(?:mut\s+)?(\w+)', re.M)


def items_of(path):
    text = strip_comments(open(path, encoding='utf-8').read())
    out = {}
    for m in ITEM.finditer(text):
        out[m.group(3)] = (m.group(1) or '').strip() or 'private'
    for m in re.finditer(r'macro_rules!\s*(\w+)', text):
        out[m.group(1)] = 'macro'
    if 'task_local!' in text or 'thread_local!' in text or 'lazy_static!' in text:
        for m in re.finditer(r'^\s+(pub(?:\([^)]*\))?\s+)?static\s+(\w+)\s*:', text, re.M):
            out[m.group(2)] = (m.group(1) or '').strip() or 'private'
    return out


# the root namespace
names, globs = use_names(root_text)
mods = {}
lines = root_text.split('\n')
prev = ''
for line in lines:
    m = re.match(r'^(pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*(;|\{)', line)
    if m:
        mods[m.group(2)] = ('test' if prev.strip() == '#[cfg(test)]' else 'production', m.group(3))
    if line.strip():
        prev = line
names |= set(mods)
glob_names = {}
for g in globs:
    if g in mods and mods[g][1] == ';':
        p = os.path.join(GM, g + '.rs')
        if os.path.exists(p):
            for n, vis in items_of(p).items():
                if vis != 'private':
                    glob_names[n] = g
names |= set(glob_names)
names |= {'emit_root_target_probe', 'proof_work'}

rows = []
for child, (kind, form) in sorted(mods.items()):
    if form != ';':
        continue
    p = os.path.join(GM, child + '.rs')
    if not os.path.exists(p):
        p = os.path.join(GM, child, 'mod.rs')
    text = open(p, encoding='utf-8').read()
    if not re.search(r'^\s*use\s+super::\*;', text, re.M):
        rows.append((child, kind, None, []))
        continue
    body = strip_comments(text)
    own = set(items_of(p))
    own |= {m.group(1) for m in re.finditer(r'\blet\s+(?:mut\s+)?(\w+)', body)}
    used = set()
    for n in names:
        if n in own:
            continue
        if re.search(r'(?<![.\w:])' + re.escape(n) + r'\b(?!\s*:[^:])', body):
            used.add(n)
    rows.append((child, kind, len(used), sorted(used)))

out = sys.argv[2] if len(sys.argv) > 2 else None
f = open(out, 'w') if out else sys.stdout
f.write('child\tkind\tsuper_glob_names\tnames\n')
for child, kind, n, used in sorted(rows, key=lambda r: (r[1], -1 if r[2] is None else r[2], r[0])):
    f.write('%s\t%s\t%s\t%s\n' % (child, kind, 'no-glob' if n is None else n, ' '.join(used)))
if out:
    f.close()
glob_rows = [r for r in rows if r[2] is not None]
print('root namespace names:', len(names), '; children:', len(rows), '; with `use super::*;`:', len(glob_rows),
      '(production %d, test %d)' % (sum(1 for r in glob_rows if r[1] == 'production'), sum(1 for r in glob_rows if r[1] == 'test')))
