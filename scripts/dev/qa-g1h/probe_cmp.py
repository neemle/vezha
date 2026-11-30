#!/usr/bin/env python3
"""probe_cmp.py MANIFEST LOG_BEFORE LOG_AFTER : per probe and per place, the outcome (ok or error codes) before and after."""
import sys, re, json, collections

man = json.load(open(sys.argv[1]))
cat_name = {'i': 'items', 'f': 'fields', 'm': 'methods'}
places = ['top', 'http', 'boot', 'in', 'gc']
pat = re.compile(r'(?:^|/)qa_pr_(top|http|boot|in|gc)_([ifm])\.rs:(\d+):\d+: error(?:\[(E\d+)\])?: (.*)')


def parse(path):
    out = collections.defaultdict(set)  # (place, cat, line) -> codes
    other = []
    exit_line = None
    for l in open(path, errors='replace'):
        l = l.rstrip('\n')
        m = pat.search(l)
        if m:
            out[(m.group(1), m.group(2), int(m.group(3)))].add(m.group(4) or 'err')
        elif ': error' in l and 'qa_pr_' not in l:
            other.append(l)
        if l.startswith('exit '):
            exit_line = l
    return out, other, exit_line


b, bo, be = parse(sys.argv[2])
a, ao, ae = parse(sys.argv[3])
print('before: exit=%s, errors outside the probes: %d ; after: exit=%s, errors outside the probes: %d' % (be, len(bo), ae, len(ao)))
for l in (bo + ao)[:10]:
    print('  OUTSIDE', l[:200])
diff_rows = []
summary = collections.Counter()
total = 0
for cat, key in (('i', 'items'), ('f', 'fields'), ('m', 'methods')):
    for (line, pid, f, owner) in man[key]:
        for pl in places:
            ob = tuple(sorted(b.get((pl, cat, line), ())))
            oa = tuple(sorted(a.get((pl, cat, line), ())))
            total += 1
            summary[(pl, 'before ' + ('ok' if not ob else ','.join(ob)), 'after ' + ('ok' if not oa else ','.join(oa)))] += 1
            if ob != oa:
                diff_rows.append((pl, pid, f, ob, oa))
print('probes x places: %d' % total)
for k, v in sorted(summary.items()):
    print('  %-5s %-22s %-22s %d' % (k[0], k[1], k[2], v))
print('DIFFERENT outcome (before != after): %d' % len(diff_rows))
for r in diff_rows:
    print('  DIFF %-5s %-48s %-28s before=%s after=%s' % (r[0], r[1], r[2].split('/')[-1], r[3] or 'ok', r[4] or 'ok'))
# the table per probe for the outside places (one row per probe: top outcome)
if '--table' in sys.argv:
    for cat, key in (('i', 'items'), ('f', 'fields'), ('m', 'methods')):
        for (line, pid, f, owner) in man[key]:
            ob = tuple(sorted(b.get(('top', cat, line), ())))
            oa = tuple(sorted(a.get(('top', cat, line), ())))
            print('ROW %-6s %-50s %-18s outside before=%-8s after=%-8s | inside after=%s' % (key, pid, f.split('/')[-1], ','.join(ob) or 'ok', ','.join(oa) or 'ok', ','.join(sorted(a.get(('in', cat, line), ()))) or 'ok'))
