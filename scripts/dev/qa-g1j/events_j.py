#!/usr/bin/env python3
"""G1j QA: the tracing events of the production text of grpc_modes (root + children), per file, before (main) and after (tip).
An event = a call of info!/warn!/error!/debug!/trace!/event! with its whole argument list (balanced parens, strings skipped),
whitespace-normalised.  Test code (from the first #[cfg(test)] mod of a file) is not read.
Prints the events whose file changed (the moved ones) with the old and new target."""
import re, os, sys, collections

B = '/t/main/rust-backend/crates/vezha-backend/src'
A = '/t/tip/rust-backend/crates/vezha-backend/src'
MAC = re.compile(r'\b(info|warn|error|debug|trace|event)!\s*[\(\{]')


def production(text):
    m = re.search(r'^#\[cfg\(test\)\]\s*\n\s*(pub(\([a-z]+\))? )?mod \w+', text, re.M)
    return text[:m.start()] if m else text


def calls(text):
    out = []
    for m in MAC.finditer(text):
        # skip a match inside a line comment
        ls = text.rfind('\n', 0, m.start()) + 1
        if text[ls:m.start()].lstrip().startswith('//'):
            continue
        op = text[m.end() - 1]
        cl = ')' if op == '(' else '}'
        i, d, in_str = m.end(), 1, False
        start_ctx = text[m.start():m.start()+90]
        while d:
            if i >= len(text):
                print("UNBALANCED", ' '.join(start_ctx.split()))
                break
            c = text[i]
            if in_str:
                if c == '\\':
                    i += 1
                elif c == '"':
                    in_str = False
            else:
                if c == "'" and (text[i + 2:i + 3] == "'" or (text[i + 1:i + 2] == '\\' and text[i + 3:i + 4] == "'")):
                    i += 3 if text[i + 2:i + 3] == "'" else 4
                    continue
                if c == '"':
                    in_str = True
                elif c == op:
                    d += 1
                elif c == cl:
                    d -= 1
            i += 1
        out.append(' '.join(text[m.start():i].split()))
    return out


def tree(root):
    res = collections.defaultdict(list)
    files = ['grpc_modes.rs'] + ['grpc_modes/' + f for f in sorted(os.listdir(os.path.join(root, 'grpc_modes'))) if f.endswith('.rs')]
    for f in files:
        txt = production(open(os.path.join(root, f), encoding='utf-8', newline='').read())
        for c in calls(txt):
            res[c].append(f)
    return res


b, a = tree(B), tree(A)
moved = []
for c, fs in b.items():
    fa = a.get(c, [])
    for f in fs:
        if f in fa:
            fa = list(fa)
            fa.remove(f)
    # fs entries not matched in the tip by same file
    old = collections.Counter(b[c])
    new = collections.Counter(a.get(c, []))
    for f in (old - new):
        moved.append((c, f, sorted((new - old).keys())))
lost = [c for c in b if c not in a]
added = [c for c in a if c not in b]
print('events before: %d, after: %d; calls with no counterpart after: %d; new calls: %d' % (sum(len(v) for v in b.values()), sum(len(v) for v in a.values()), len(lost), len(added)))
rows = sorted(set((f, tuple(n), c) for c, f, n in moved))
print('events whose file changed: %d' % len(rows))
per = collections.Counter()
for f, n, c in rows:
    lvl = c.split('!')[0]
    per[(n[0] if n else '?', lvl)] += 1
    print('%-18s -> %-26s %s' % (f, ','.join(os.path.basename(x) for x in n), c[:170]))
print('SUMMARY by new file and level:', dict(per))
