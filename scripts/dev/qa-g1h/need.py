import re, sys
cat = sys.argv[1]
strip = open('/w/strip-%s.log.strip' % cat).read().splitlines()
log = open('/w/strip-%s.log' % cat, errors='replace').read()
removed = []
for l in strip:
    if l.startswith('REMOVED'):
        parts = l.split()
        # REMOVED cat file owner ctx...
        removed.append((parts[2], parts[3], parts[4] if len(parts) > 4 else ''))
named = set()
if cat == 'field':
    for m in re.finditer(r'field `(\w+)` of struct `[\w:]*?(\w+)` is private', log):
        named.add((m.group(2), m.group(1)))
    unneeded = [r for r in removed if (r[1].split('::')[-1], r[2]) not in named]
elif cat == 'method':
    for m in re.finditer(r'(?:method|associated function) `(\w+)` is private', log):
        named.add(m.group(1))
    unneeded = [r for r in removed if r[1].split('::')[-1] not in named]
else:
    for m in re.finditer(r'`(\w+)`', log):
        named.add(m.group(1))
    unneeded = [r for r in removed if r[1] not in named]
print('removed %d words, named in the compiler errors: %d, NOT named: %d' % (len(removed), len(removed) - len(unneeded), len(unneeded)))
for u in unneeded:
    print('  NOT-NAMED', u)
