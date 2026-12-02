#!/usr/bin/env python3
"""VEZHA-37 F1a: the crate-facing export surface of `grpc_modes`, computed two ways and compared.

  old   = the root of the OLD tree (the glob re-exports): every `[#[cfg(test)]] pub(crate) use child::*;` is expanded by
          READING THE CHILD (its top-level items, each with its own visibility word and `#[cfg(test)]`); a glob carries a
          name at the narrower of the item's visibility and the glob's, so the crate-facing names are the `pub` /
          `pub(crate)` items of the children behind a `pub(crate)` glob.
  new   = the root of the NEW tree: the names of the explicit `[#[cfg(test)]] pub(crate) use child::{A, B};` lines (and the
          single-name form), each checked against the child (the name is defined there, its own visibility is `pub` or
          `pub(crate)`, it is not `pub(super)`: that would be a widening).

usage: surface.py old OLD_SRC_DIR                 print the old surface
       surface.py new NEW_SRC_DIR                 print the new surface
       surface.py users OLD_SRC_DIR               per name of the old surface: outside files that name it, production /
                                                  test-support (declared under cfg(test), or an inline cfg(test) module)
       surface.py compare OLD_SRC_DIR NEW_SRC_DIR [--allow-removed FILE]
                                                  new must be a subset of old, name by name with the same visibility and the
                                                  same cfg(test); the removed names are listed with their outside users
                                                  (token level: files other than grpc_modes' own that name them) and must
                                                  have none; exit 1 on a difference

SRC_DIR is `rust-backend/crates/vezha-backend/src`. The lexer is `scripts/dev/qa-g1h/qa_purity.py`."""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'qa-g1h'))
import qa_purity as Q  # noqa: E402


def blank_comments(text):
    """the whole-line `//` comments removed (enough for the declaration lines this tool reads: a regex that also strips
    block comments or trailing comments eats code after a string that holds `/*` or `//`)"""
    return re.sub(r'(?m)^\s*//[^\n]*$', '', text)


USE_RE = re.compile(r'((?:#\[[^\]]*\]\s*)*)(pub(?:\([^)]*\))?\s+)?use\s+([^;]+);')


def root_uses(src_dir):
    """every `use` statement of the root at line start: (attrs, vis, body)."""
    text = blank_comments(open(os.path.join(src_dir, 'grpc_modes.rs'), encoding='utf-8').read())
    out = []
    for m in re.finditer(r'(?m)^' + USE_RE.pattern, text):
        attrs = ' '.join(m.group(1).split())
        vis = (m.group(2) or '').strip() or 'private'
        body = ' '.join(m.group(3).split())
        out.append((attrs, vis, body))
    return out


def use_names(body):
    """`child::*` -> (child, ['*']); `child::A` -> (child, ['A']); `child::{A, B}` -> (child, ['A', 'B']); None when not shaped so"""
    m = re.fullmatch(r'([a-z_][a-z0-9_]*)::(\*|[A-Za-z_][A-Za-z0-9_]*|\{[^{}]*\})', body)
    if not m:
        return None
    child, rest = m.group(1), m.group(2)
    if rest.startswith('{'):
        names = [n.strip() for n in rest[1:-1].split(',') if n.strip()]
    else:
        names = [rest]
    return child, names


def module_file(src_dir, name):
    gm = os.path.join(src_dir, 'grpc_modes')
    for p in (os.path.join(gm, name + '.rs'), os.path.join(gm, name, 'mod.rs')):
        if os.path.exists(p):
            return p
    return None


def vis_of(it):
    t = it.toks
    k = Q.first_real_token(t)
    if k < len(t) and t[k] == 'pub':
        if k + 1 < len(t) and t[k + 1] == '(':
            return 'pub(' + t[k + 2] + ')'
        return 'pub'
    return 'private'


def cfg_test(it):
    k = Q.first_real_token(it.toks)
    return 'cfg ( test )' in ' '.join(it.toks[:k])


def child_items(src_dir, child):
    """name -> (kind, visibility, cfg_test) of the top-level named items of a child"""
    p = module_file(src_dir, child)
    src = open(p, encoding='utf-8').read()
    toks = Q.lex(src)
    out = []
    Q.parse(toks, 0, len(toks), '', out, p, src)
    names = {}
    for it in out:
        if it.scope == '' and it.kind == 'macro' and 'task_local' in it.toks:
            # `tokio::task_local! { pub(crate) static NAME: T; }` defines items: the one macro item of the children (the
            # G1k QA tool, which skipped macros, counted 63 names and missed `LEGACY_HELLO_TEST_COUNTER`; the compiler did not)
            t = it.toks
            c = cfg_test(it)
            for i, tok in enumerate(t):
                if tok == 'static' and i + 1 < len(t):
                    v = 'private'
                    if i > 0 and t[i - 1] == 'pub':
                        v = 'pub'
                    elif i > 3 and t[i - 1] == ')' and t[i - 3] == '(' and t[i - 4] == 'pub':
                        v = 'pub(' + t[i - 2] + ')'
                    names[t[i + 1]] = ('static', v, c)
            continue
        if it.scope != '' or it.kind in ('use', 'mod', 'impl', 'macro', 'inner_attr', 'dangling_comments'):
            continue
        names[it.name] = (it.kind, vis_of(it), cfg_test(it))
    return names


def narrower(a, b):
    order = {'private': 0, 'pub(super)': 1, 'pub(crate)': 2, 'pub': 3}
    return a if order[a] <= order[b] else b


def old_surface(src_dir):
    """{(child, name): (vis, cfg_test)} for the crate-facing names (carried at `pub(crate)`)"""
    surface = {}
    for attrs, vis, body in root_uses(src_dir):
        parsed = use_names(body)
        if not parsed or parsed[1] != ['*'] or module_file(src_dir, parsed[0]) is None:
            continue
        glob_vis = vis
        child = parsed[0]
        for name, (kind, v, c) in child_items(src_dir, child).items():
            carried = narrower(v, glob_vis)
            if carried in ('pub(crate)', 'pub'):
                surface[(child, name)] = (carried, c or 'cfg(test)' in attrs.replace(' ', ''))
    # the explicit lists the root already had (the policy names, `AgentFrameStats`): surface in both trees
    for key, value in new_surface(src_dir, []).items():
        surface.setdefault(key, value)
    return surface


def new_surface(src_dir, problems):
    """{(child, name): (vis, cfg_test)} from the explicit lists; problems gets every name that is not a plain, audited form"""
    surface = {}
    for attrs, vis, body in root_uses(src_dir):
        parsed = use_names(body)
        if vis not in ('pub(crate)', 'pub') or not parsed or module_file(src_dir, parsed[0]) is None:
            continue
        child, names = parsed
        is_test = 'cfg(test)' in attrs.replace(' ', '')
        if vis != 'pub(crate)':
            problems.append('%s: a re-export wider than pub(crate): %s' % (child, vis))
        items = child_items(src_dir, child)
        for n in names:
            if n == '*':
                problems.append('%s: a glob among the crate-facing lines' % child)
                continue
            if ' as ' in n:
                problems.append('%s: an alias %r' % (child, n))
                continue
            if n not in items:
                problems.append('%s::%s is not a top-level item of the child' % (child, n))
                continue
            kind, v, c = items[n]
            if v not in ('pub', 'pub(crate)'):
                problems.append('%s::%s is %s in the child: re-exporting it at pub(crate) would WIDEN it' % (child, n, v))
            if c and not is_test:
                problems.append('%s::%s is cfg(test) in the child and the re-export is not' % (child, n))
            if (child, n) in surface:
                problems.append('%s::%s is listed twice' % (child, n))
            surface[(child, n)] = ('pub(crate)', is_test)
    return surface


def outside_users(src_dir, names):
    """name -> files outside the grpc_modes tree that name it (token level, comments and strings excluded)"""
    gm = os.path.join(src_dir, 'grpc_modes')
    root = os.path.join(src_dir, 'grpc_modes.rs')
    found = collections.defaultdict(list)
    for r, _, fs in os.walk(src_dir):
        for f in fs:
            if not f.endswith('.rs'):
                continue
            p = os.path.join(r, f)
            if p.startswith(gm + os.sep) or p == root:
                continue
            toks = Q.lex(open(p, encoding='utf-8').read())
            ids = collections.Counter(t[1] for t in toks if t[0] == 'id')
            if not ids.get('grpc_modes'):
                continue
            for n in names:
                if ids.get(n):
                    found[n].append(os.path.relpath(p, src_dir).replace(os.sep, '/'))
    return found


def test_only_files(src_dir):
    """the set of files below src_dir that are compiled only under cfg(test): reached through a `#[cfg(test)] mod x;`
    declaration, transitively (a file declared by a test-only file is test-only)."""
    found = set()

    def resolve(owner, name):
        base = os.path.dirname(owner)
        stem = os.path.basename(owner)[:-3]
        if stem in ('main', 'lib', 'mod'):
            d = base
        else:
            d = os.path.join(base, stem)
        for p in (os.path.join(d, name + '.rs'), os.path.join(d, name, 'mod.rs')):
            if os.path.exists(p):
                return p
        return None

    def walk(path, under_test):
        text = blank_comments(open(path, encoding='utf-8').read())
        for m in re.finditer(r'(?m)^((?:\s*#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;', text):
            child = resolve(path, m.group(2))
            if child is None:
                continue
            is_test = under_test or 'cfg(test)' in m.group(1).replace(' ', '')
            if is_test:
                found.add(child)
            walk(child, is_test)

    walk(os.path.join(src_dir, 'main.rs'), False)
    return found


def strip_inline_test_mods(toks):
    """the tokens without the bodies of the inline `#[cfg(test)] mod name { .. }` blocks"""
    out = []
    i = 0
    pat = ['#', '[', 'cfg', '(', 'test', ')', ']']
    while i < len(toks):
        if [t[1] for t in toks[i:i + 7]] == pat:
            j = i + 7
            while j < len(toks) and toks[j][1] in ('pub', 'mod') or (j < len(toks) and toks[j][0] == 'id' and toks[j - 1][1] == 'mod'):
                j += 1
            if j < len(toks) and toks[j][1] == '{' and toks[j - 2][1] == 'mod':
                depth = 0
                while j < len(toks):
                    if toks[j][1] == '{':
                        depth += 1
                    elif toks[j][1] == '}':
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                i = j + 1
                continue
        out.append(toks[i])
        i += 1
    return out


def users_table(src_dir):
    """per name of the OLD surface: the outside files that name it, split into production files (inline cfg(test) modules
    stripped) and test-support files (compiled only under cfg(test), plus the inline test modules of production files)."""
    old = old_surface(src_dir)
    gm = os.path.join(src_dir, 'grpc_modes')
    root = os.path.join(src_dir, 'grpc_modes.rs')
    tests = test_only_files(src_dir)
    names = sorted(set(n for _, n in old))
    prod = collections.defaultdict(set)
    test = collections.defaultdict(set)
    for r, _, fs in os.walk(src_dir):
        for f in fs:
            if not f.endswith('.rs'):
                continue
            p = os.path.join(r, f)
            if p.startswith(gm + os.sep) or p == root:
                continue
            rel = os.path.relpath(p, src_dir).replace(os.sep, '/')
            toks = Q.lex(open(p, encoding='utf-8').read())
            if not any(t[0] == 'id' and t[1] == 'grpc_modes' for t in toks):
                continue
            whole = collections.Counter(t[1] for t in toks if t[0] == 'id')
            if p in tests:
                for n in names:
                    if whole.get(n):
                        test[n].add(rel)
                continue
            kept = collections.Counter(t[1] for t in strip_inline_test_mods(toks) if t[0] == 'id')
            for n in names:
                if kept.get(n):
                    prod[n].add(rel)
                if whole.get(n) and whole[n] > kept.get(n, 0):
                    test[n].add(rel + ' (inline cfg(test))')
    return old, prod, test


def show_users(src_dir):
    old, prod, test = users_table(src_dir)
    by_child = collections.defaultdict(list)
    for (child, name), (vis, c) in sorted(old.items()):
        by_child[child].append((name, vis, c))
    print('%-14s %-38s %-10s %-9s %5s %5s  %s' % ('child', 'name', 'vis', 'item', 'prod', 'test', 'decision'))
    totals = collections.Counter()
    for child, rows in sorted(by_child.items()):
        for name, vis, c in rows:
            p, t = len(prod.get(name, ())), len(test.get(name, ()))
            if p:
                decision = 'pub(crate) use (production)'
            elif t:
                decision = '#[cfg(test)] pub(crate) use'
            else:
                decision = 'not re-exported (root-private)'
            totals[decision] += 1
            print('%-14s %-38s %-10s %-9s %5d %5d  %s' % (child, name, vis, 'cfg(test)' if c else '', p, t, decision))
    print('TOTAL %d names: %s' % (len(old), ', '.join('%d %s' % (v, k) for k, v in sorted(totals.items()))))
    print('production files naming any: %d; test-support files naming any: %d' % (
        len(set().union(*prod.values())) if prod else 0, len(set(f.split(' ')[0] for s in test.values() for f in s))))


def show(surface):
    for (child, name), (vis, c) in sorted(surface.items()):
        print('%-14s %-38s %-10s %s' % (child, name, vis, 'cfg(test)' if c else ''))
    print('TOTAL %d names (%d cfg(test))' % (len(surface), sum(1 for v in surface.values() if v[1])))


def main(argv):
    if len(argv) >= 3 and argv[1] == 'old':
        show(old_surface(argv[2]))
        return 0
    if len(argv) >= 3 and argv[1] == 'users':
        show_users(argv[2])
        return 0
    if len(argv) >= 3 and argv[1] == 'new':
        problems = []
        show(new_surface(argv[2], problems))
        for p in problems:
            print('PROBLEM', p)
        return 1 if problems else 0
    if len(argv) >= 4 and argv[1] == 'compare':
        old = old_surface(argv[2])
        problems = []
        new = new_surface(argv[3], problems)
        bad = 0
        for p in problems:
            print('PROBLEM', p)
            bad += 1
        for key in sorted(set(new) - set(old)):
            print('ADDED   (not in the old surface)', key, new[key])
            bad += 1
        for key in sorted(set(new) & set(old)):
            if old[key][0] != new[key][0]:
                print('VISIBILITY differs', key, old[key], new[key])
                bad += 1
            if old[key][1] and not new[key][1]:
                print('CFG(test) LOST', key, 'old', old[key][1], 'new', new[key][1])
                bad += 1
            elif new[key][1] and not old[key][1]:
                # a name only test code reads: re-exported under cfg(test) (a narrowing for the production build)
                print('TEST-ONLY   %-14s %-38s (was unconditional)' % key)
        removed = sorted(set(old) - set(new))
        users = outside_users(argv[2], [n for _, n in removed])
        for key in removed:
            u = users.get(key[1], [])
            print('REMOVED %-14s %-38s outside users: %s' % (key[0], key[1], ', '.join(u) if u else 'none'))
            if u:
                bad += 1
        print('old %d, new %d, kept %d, removed %d (%d with an outside user), added %d' % (
            len(old), len(new), len(set(old) & set(new)), len(removed), sum(1 for k in removed if users.get(k[1])),
            len(set(new) - set(old))))
        return 1 if bad else 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
