#!/usr/bin/env python3
"""independent field comparison of one struct: python3 fields.py BEFORE_FILE AFTER_FILE 'pub struct AgentHub {'
Splits the struct body into fields by an own scanner (doc/attr lines + the field line up to its top-level comma),
compares (name, type, attributes, doc comments) of the two states with the `pub(super) ` word stripped."""
import re
import sys

BS = chr(92)


def body(path, head):
    t = open(path, newline='').read()
    assert t.count(head) == 1, (path, head, t.count(head))
    i = t.index(head)
    j = i + len(head)
    depth = 1
    k = j
    while depth:
        c = t[k]
        if c == '"':
            k += 1
            while t[k] != '"':
                k += 2 if t[k] == BS else 1
        elif t[k:k + 2] == '//':
            k = t.index('\n', k) - 1
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
        k += 1
    return t[j:k - 1]


def fields(b):
    out = []
    docs = []
    attrs = []
    cur = None
    for ln in b.split('\n'):
        s = ln.strip()
        if not s:
            continue
        if cur is None:
            if s.startswith('///'):
                docs.append(s)
                continue
            if s.startswith('#['):
                attrs.append(s)
                continue
            cur = s
        else:
            cur += ' ' + s
        code = re.sub(r'//.*$', '', cur)
        if code.count('<') - code.count('>') + code.count('(') - code.count(')') == 0 and code.rstrip().endswith(','):
            word = cur.startswith('pub(super) ')
            decl = re.sub(r'\s+', ' ', cur)
            if word:
                decl = decl[len('pub(super) '):]
            name, _, ty = decl.partition(':')
            out.append((name.strip(), ty.strip(), tuple(attrs), tuple(docs), word))
            cur = None
            docs = []
            attrs = []
    assert cur is None and not docs and not attrs, (cur, docs, attrs)
    return out


b = fields(body(sys.argv[1], sys.argv[3]))
a = fields(body(sys.argv[2], sys.argv[3]))
print('before fields', len(b), 'after fields', len(a), 'after with pub(super)', sum(1 for x in a if x[4]),
      'before with a word', sum(1 for x in b if x[4]))
same = [x[:4] for x in b] == [x[:4] for x in a]
print('names, types, attributes, doc comments identical and in order:', same)
for x, y in zip(b, a):
    if x[:4] != y[:4]:
        print('DIFF', x[0], y[0])
sys.exit(0 if same else 1)
