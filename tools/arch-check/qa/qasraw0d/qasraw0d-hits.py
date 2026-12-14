import json, sys, re
# usage: qasraw0d-hits.py [filter-substring ...] < cargo-json ; prints one line per disallowed/unsafe report
filters = sys.argv[1:]
seen = set()
n = 0
errors = 0
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        o = json.loads(line)
    except ValueError:
        continue
    if o.get("reason") != "compiler-message":
        continue
    m = o["message"]
    if m.get("level") == "error":
        errors += 1
        print("ERROR:", (m.get("rendered") or m.get("message"))[:300].replace("\n", " | "))
        continue
    code = (m.get("code") or {}).get("code") or ""
    if not (code.startswith("clippy::disallowed") or code == "unsafe_code"):
        continue
    prim = [s for s in m.get("spans", []) if s.get("is_primary")]
    if not prim:
        print("NOSPAN", m.get("message", "")[:150])
        continue
    s = prim[0]
    exp = s.get("expansion")
    inner = ""
    if exp:
        d = exp.get("def_site_span") or {}
        inner = " [expansion def: %s]" % (d.get("file_name") or "")[-70:]
    key = (m["message"], s["file_name"], s["line_start"])
    if key in seen:
        continue
    seen.add(key)
    text = "%s  %s:%s%s" % (m["message"][:90], s["file_name"], s["line_start"], inner)
    if not filters or any(f in text for f in filters):
        print(text)
        n += 1
print("-- %d reports shown, %d compile errors" % (n, errors))
