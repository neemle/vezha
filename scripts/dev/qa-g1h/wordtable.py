import subprocess, re, collections

out = subprocess.run(['python3', '/w/qa_purity.py', '/t/main/rust-backend/crates/vezha-backend/src', '/t/tip/rust-backend/crates/vezha-backend/src'], capture_output=True, text=True).stdout
items, fields, methods = [], collections.OrderedDict(), []
for l in out.splitlines():
    m = re.match(r'  WORD (\S+)\s+(item|field|method)\s+(\S+)\s+(.+?)\s+(pub \( \w+ \))\s+next: (.*)', l)
    if not m:
        continue
    f, cat, kind, name, word, nxt = m.groups(); name = name.replace('impl ', '')
    f = f.replace('gm/', '')
    if cat == 'item':
        items.append((f, kind, name))
    elif cat == 'field':
        fields.setdefault((f, name), []).append(nxt.split()[0])
    else:
        methods.append((f, name))
print('ITEMS', len(items))
for f, k, n in sorted(items):
    print('| %s | %s | `%s` |' % (f, k, n))
print('FIELDS', sum(len(v) for v in fields.values()))
for (f, s), v in sorted(fields.items()):
    print('| %s | `%s` | %d | %s |' % (f, s, len(v), ', '.join(v)))
print('METHODS', len(methods))
for f, n in sorted(methods):
    print('| %s | `%s` |' % (f, n))
