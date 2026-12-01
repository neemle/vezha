#!/usr/bin/env python3
"""d8 trial: compile rounds that add `pub(super)` words named by the compiler on /t/d8 (agent_hub.rs, runtime_state.rs).
usage: d8loop.py ROUND_LOG   (reads the cargo log, edits the two files, prints the words added)"""
import re, sys, os

R = '/w/strip/rust-backend/crates/vezha-backend/src/grpc_modes/'
FILES = ['agent_hub.rs', 'runtime_state.rs']
log = open(sys.argv[1], errors='replace').read()
text = {f: open(R + f, newline='').read() for f in FILES}
added = []


def add_item(name):
    for f in FILES:
        pat = re.compile(r'^((?:async )?fn|struct|enum|const|type|static) %s\b' % re.escape(name), re.M)
        m = pat.search(text[f])
        if m:
            text[f] = text[f][:m.start()] + 'pub(super) ' + text[f][m.start():]
            added.append(('item', f, name))
            return True
    return False


def add_method(name):
    for f in FILES:
        pat = re.compile(r'^(    )((?:async )?fn) %s\b' % re.escape(name), re.M)
        for m in pat.finditer(text[f]):
            line_start = m.start()
            text[f] = text[f][:line_start] + '    pub(super) ' + text[f][m.start(2):]
            added.append(('method', f, name))
            return True
    return False


def add_field(struct, field):
    for f in FILES:
        m = re.search(r'^(?:pub(?:\([a-z]+\))? )?struct %s\b[^{]*\{' % re.escape(struct), text[f], re.M)
        if not m:
            continue
        end = text[f].find('\n}\n', m.end())
        body = text[f][m.end():end]
        fm = re.search(r'^    (?!pub)(%s):' % re.escape(field), body, re.M)
        if fm:
            s = m.end() + fm.start()
            text[f] = text[f][:s] + '    pub(super) ' + text[f][s + 4:]
            added.append(('field', f, struct + '.' + field))
            return True
    return False


seen = set()
for l in log.splitlines():
    mp = re.search(r'fields (.*) of struct `(?:[\w:]*::)?(\w+)` are private', l)
    if mp:
        for fld in re.findall(r'`(\w+)`', mp.group(1)):
            if ('f', fld, mp.group(2)) not in seen:
                seen.add(('f', fld, mp.group(2)))
                add_field(mp.group(2), fld)
        continue
    m = re.search(r'(?:method|associated function) `(\w+)` is private', l)
    if m and ('m', m.group(1)) not in seen:
        seen.add(('m', m.group(1)))
        add_method(m.group(1))
        continue
    m = re.search(r'field `(\w+)` of struct `(?:[\w:]*::)?(\w+)` is private', l)
    if m and ('f', m.group(1), m.group(2)) not in seen:
        seen.add(('f', m.group(1), m.group(2)))
        add_field(m.group(2), m.group(1))
        continue
    m = re.search(r'error\[E04(?:25|33|12|22)\]: cannot find (?:function|type|struct, variant or union type|value|\w+) `(\w+)`', l)
    if m and ('i', m.group(1)) not in seen:
        seen.add(('i', m.group(1)))
        add_item(m.group(1))
for f in FILES:
    open(R + f, 'w', newline='').write(text[f])
print('added %d words: %s' % (len(added), {k: sum(1 for a in added if a[0] == k) for k in ('item', 'method', 'field')}))
for a in added:
    print('WORD', *a)
