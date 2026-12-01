#!/usr/bin/env python3
"""probe_read.py NAMES JSONLOG OUT : map the rustc JSON diagnostics of the probe file to a per-name outcome (ok / error code)."""
import json
import sys
from collections import Counter

names = [l.strip() for l in open(sys.argv[1]) if l.strip()]
HEADER = 4
res = {}
for line in open(sys.argv[2], encoding='utf-8', errors='replace'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        d = json.loads(line)
    except Exception:
        continue
    m = d.get('message')
    if not m or m.get('level') != 'error':
        continue
    code = (m.get('code') or {}).get('code') or 'other'
    for sp in m.get('spans', []):
        if sp['file_name'].endswith('f1a_probe.rs') and sp.get('is_primary'):
            i = sp['line_start'] - HEADER - 1
            if 0 <= i < len(names):
                res.setdefault(names[i], set()).add(code)
with open(sys.argv[3], 'w') as f:
    for n in names:
        f.write('%s\t%s\n' % (n, ','.join(sorted(res[n])) if n in res else 'ok'))
print(Counter(','.join(sorted(v)) for v in res.values()), 'ok =', len(names) - len(res))
