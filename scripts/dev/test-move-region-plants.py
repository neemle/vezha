#!/usr/bin/env python3
"""Plants on scripts/dev/move-region.py (VEZHA-37 G1g): each plant breaks the tool in ONE way (a text mutation of a
temp copy) and the self-test (test-move-region.py, pointed at the copy by MOVE_REGION_TOOL) must be RED.

    python3 scripts/dev/test-move-region-plants.py        # exit 0 only when the clean tool is green and every plant is red

Not part of CI. A plant whose `old` text no longer occurs exactly once is an error (the tool changed: update it).
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "move-region.py")
TEST = os.path.join(HERE, "test-move-region.py")

PLANTS = [
    # the ten of the slice brief
    ("P01 lexer ignores raw strings", 'elif c in "rbc" and STRING_PREFIX.match(text, i)', 'elif False and c in "rbc" and STRING_PREFIX.match(text, i)'),
    ("P02 lexer treats ' as a string start", "        elif c == '\"':", "        elif c in ('\"', \"'\"):"),
    ("P03 lexer ignores doc comments", '        if c == "/" and i + 1 < n and text[i + 1] == "/":',
     '        if c == "/" and i + 1 < n and text[i + 1] == "/" and text[i + 2:i + 3] != "/":'),
    ("P04 cut inside an attribute (the unit starts after the attributes)",
     '"kind": hm.group("kind"), "name": hm.group("name"), "ustart": ustart, "uend": uend,',
     '"kind": hm.group("kind"), "name": hm.group("name"), "ustart": (p2 if p2 != q else ustart), "uend": uend,'),
    ("P05 the new blocks do not copy the impl head verbatim", '            pieces.append(eol * (n + 1) + prefix + "{" + eol)',
     '            pieces.append(eol * (n + 1) + blk["head"] + " {" + eol)'),
    ("P06 an unknown method name is not refused", "    if unknown:\n", "    if False:\n"),
    ("P07 no atomic write (writes the file in place)", "        os.replace(tmp, path)\n",
     '        open(path, "w", encoding="utf-8", newline="").write(text)\n'),
    ("P08 a duplicated method name is accepted", "    if d:\n        refuse(\"duplicate member names in the block (a cfg-gated twin?)",
     "    if False:\n        refuse(\"duplicate member names in the block (a cfg-gated twin?)"),
    ("P09 verify-methods ignores attributes", "    if drop_vis:\n        mk = mask(raw)\n",
     '    raw = re.sub(r"#\\[[^\\]]*\\]", "", raw)\n    if drop_vis:\n        mk = mask(raw)\n'),
    ("P10 the round trip loses the trailing newline", '    return new_text, {"blocks": len(run), "members"',
     '    return new_text.rstrip("\\n"), {"blocks": len(run), "members"'),
    # more
    ("P11 a newline inside a block comment is a line end", '        if nl in info["comment_nl"]:', "        if False:"),
    ("P12 a trait impl may be split", '    if blk["trait"]:\n        refuse("line %d: %r is a trait impl', '    if False:\n        refuse("line %d: %r is a trait impl'),
    ("P13 the inserted text always uses LF", '    eol = blk["eol"]\n    prefix = blk["prefix"]', '    eol = "\\n"\n    prefix = blk["prefix"]'),
    ("P14 visibility-only changes are always allowed", "        if not allow_vis:\n            differing += 1", "        if False:\n            differing += 1"),
    ("P15 verify-methods does not check the order", "    if not ignore_order:\n        sb = [", "    if False:\n        sb = ["),
    ("P16 unterminated literals are not refused", '    if info["unterminated"]:\n        refuse("lexer ambiguity: an unterminated',
     '    if False:\n        refuse("lexer ambiguity: an unterminated'),
    ("P17 the self-check of the split is skipped", "    verify_split_result(text, new_text, sel, lb, blk, blocks, members, regroup, inf, tidy)\n",
     "    pass\n"),
    ("P18 merge ignores the order list", "        units = [(n, by[n]) for n in order]", "        units = units"),
    ("P19 a range may run backwards", '                if ia > ib:\n                    refuse("range', '                if False:\n                    refuse("range'),
    ("P20 an overlap of groups is not refused", '                if label[i] is not None:\n                    refuse("method %r is listed twice',
     '                if False:\n                    refuse("method %r is listed twice'),
    ("P21 set-vis overwrites another visibility word without --replace", '            if not replace:\n                refuse("member %s already has',
     '            if False:\n                refuse("member %s already has'),
    ("P22 methods --blocks-of numbers the blocks from 0", 'picked.append("impl:%s#%d" % (lb["name"], same.index(lb) + 1))',
     'picked.append("impl:%s#%d" % (lb["name"], same.index(lb)))'),
    ("P23 the tidy inverse restores one blank line whatever the gap", 't = b["eol"] * (len(gap) // len(b["eol"]) - 1) + t',
     't = b["eol"] + t'),
    ("P24 the tidy split leaves the blank lines in the unit", "                parts[0] = parts[0][n * len(eol):]\n",
     "                parts[0] = parts[0]\n"),
    ("P25 a whitespace-only blank line is accepted by --tidy", '                if re.match(r"[ \\t]*\\r?\\n", parts[0]):',
     "                if False:"),
    # the plants of the G1g QA review: tool mutants the first 206 cases let SURVIVE (M05..M12, M24) and one per fix F1..F9
    ('P26 comments and blank lines between methods attach to the PREVIOUS method',
     '        uend = e if shared else incl\n',
     '        uend = e if shared else incl\n        if not shared:\n            while uend < limit:\n                nl2 = text.find("\\n", uend)\n                nl2 = limit if nl2 < 0 or nl2 + 1 > limit else nl2 + 1\n                if m[uend:nl2].strip():\n                    break\n                uend = nl2\n'),
    ('P27 the head key drops the where clause',
     '"head": norm_ws(text[p:op]) if op >= 0 else "",',
     '"head": norm_ws(re.split(r"\\bwhere\\b", text[p:op])[0]) if op >= 0 else "",'),
    ('P28 atomic_write adds a final newline',
     '            fh.write(text)\n            fh.flush()',
     '            fh.write(text if text.endswith("\\n") else text + "\\n")\n            fh.flush()'),
    ('P29 the temp file is created in the system temp dir, not beside the target',
     'suffix=".tmp", dir=d)',
     'suffix=".tmp", dir=tempfile.gettempdir())'),
    ('P30 verify-methods ignores `async`',
     '    raw = raw.replace("\\r\\n", "\\n")\n    info = {}',
     '    raw = re.sub(r"\\basync\\s+", "", raw.replace("\\r\\n", "\\n"))\n    info = {}'),
    ('P31 verify-methods ignores the generics of a fn',
     '    raw = raw.replace("\\r\\n", "\\n")\n    info = {}',
     '    raw = re.sub(r"(fn \\w+)<[^<>]*>", r"\\1", raw.replace("\\r\\n", "\\n"))\n    info = {}'),
    ('P32 the order check compares the names only (not the impl head)',
     '        sb = [(r["head"], r["name"]) for r in before]\n        sa = [(r["head"], r["name"]) for r in after]',
     '        sb = [r["name"] for r in before]\n        sa = [r["name"] for r in after]'),
    ('P33 pub(crate) and pub(super) are equal in the strict mode',
     '        return (r["head"], r["name"], norm_member(r["raw"], loose, drop_vis=vis_drop))',
     '        return (r["head"], r["name"], norm_member(r["raw"], loose, drop_vis=vis_drop).replace("pub(super)", "pub(crate)"))'),
    ('P34 only the first 80 characters of a member are compared',
     '        return (r["head"], r["name"], norm_member(r["raw"], loose, drop_vis=vis_drop))',
     '        return (r["head"], r["name"], norm_member(r["raw"], loose, drop_vis=vis_drop)[:80])'),
    ('P35 the last method of a block is not compared (a range off by one)',
     '        recs.append({"head": head,',
     '        if i == len(blk["members"]) - 1 and len(blk["members"]) > 3:\n            continue\n        recs.append({"head": head,'),
    ('P36 --regroup places the groups alphabetically',
     '    return order\n\n\ndef split_impl_text',
     '    if regroup:\n        order.sort(key=lambda o: o[0])\n    return order\n\n\ndef split_impl_text'),
    ('P37 BOM / shebang are not skipped (QA F4)',
     '    p = 1 if text.startswith("\\ufeff") else 0',
     '    p = 0'),
    ('P38 impl attributes are not part of the verify key (QA F5)',
     '    attrs = prefix_attrs(blk["prefix"])',
     '    attrs = ""'),
    ('P39 whitespace inside a literal is normalised again (QA F1)',
     '        if not il and ch.isspace() and mc.isspace():',
     '        if ch.isspace() and mc.isspace():'),
    ('P40 a symlink is replaced, not followed (QA F6)',
     '    path = os.path.realpath(path)\n',
     ''),
    ('P41 the source-changed check is off (QA F6)',
     '            if now != expect:',
     '            if False:'),
    ('P42 unicode identifiers are cut at the first non-ASCII letter (QA F2)',
     '(?:r#)?(?P<name>[^\\W\\d]\\w*)"  # unicode',
     '(?:r#)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)"  # unicode'),
    ('P43 raw strings with more than 5 hashes are not lexed (QA F3)',
     'STRING_PREFIX = re.compile(r\'(?:br|rb|r|b|c|cr)(#*)"\')',
     'STRING_PREFIX = re.compile(r\'(?:br|rb|r|b|c|cr)(#{0,5})"\')'),
    ('P44 the mover writes the SOURCE before the destination (QA F8)',
     '    write(dest_path, out, expect=existing if os.path.exists(dest_path) else None)\n    write(src_path, new_text, expect=text)\n',
     '    write(src_path, new_text, expect=text)\n    write(dest_path, out, expect=existing if os.path.exists(dest_path) else None)\n'),
    ('P45 verify-methods compares two empty states as equal (QA F9)',
     '    if not b:\n        refuse("the BEFORE state',
     '    if False:\n        refuse("the BEFORE state'),
    ('P46 --expect-methods is ignored (QA F9)',
     'if a.expect_methods is not None and (len(b)',
     'if False and (len(b)'),
    ('P47 an internal error exits 1 (a verify-methods difference) (QA F7)',
     '        sys.exit(3)',
     '        sys.exit(1)'),
    ('P48 a non-UTF-8 file is a traceback again (QA F7)',
     '        raise Refusal("%s is not valid UTF-8 (%s)" % (path, ex.reason))',
     '        raise'),
    ('P49 the order file is written AFTER the source (QA F6)',
     '        try:\n            if a.order_out:\n                atomic_write(a.order_out, "\\n".join(inf["order"]) + "\\n")\n        except OSError as ex:\n            refuse("write failed: %s (nothing was written)" % ex)\n',
     '        pass\n'),
    ("P50 the new file made by the mover keeps mkstemp's 0600 (QA F6)",
     '                os.chmod(tmp, 0o666 & ~um)',
     '                pass'),
    ("P51 an `extern \"C\"` item is not recognised again (QA F11)",
     'extern(?:\\s+\\"_*\\")?|default)\\s+)*)"  # the mask turns',
     'extern(?:\\s+_+)?|default)\\s+)*)"  # the mask turns'),
    ("P53 a path macro item (`tokio::task_local! { .. }`) is an unnamed `other` item again (QA F11)",
     '([A-Za-z_][A-Za-z0-9_]*(?:\\s*::\\s*[A-Za-z_][A-Za-z0-9_]*)*)\\s*!", m[p:p + 120])',
     '([A-Za-z_][A-Za-z0-9_]*)\\s*!", m[p:p + 120])'),
    ("P52 an unclassifiable item that swallows an impl is not refused (QA F11)",
     'if it["kind"] == "other" and re.search(r"\\bimpl\\b", m[it["start"]:it["end"]]):',
     'if False:'),
]


def run(tool_path):
    env = dict(os.environ, MOVE_REGION_TOOL=tool_path)
    p = subprocess.run([sys.executable, TEST], capture_output=True, text=True, env=env)
    last = [ln for ln in p.stdout.splitlines() if ln.startswith("SELFTEST ")]
    failed = re.findall(r"^(?:FAIL|ERROR): (\S+)", p.stderr, re.M)
    return p.returncode, (last[-1] if last else "(no summary: %s)" % p.stderr[-200:]), failed


def main():
    src = open(TOOL, encoding="utf-8", newline="").read()
    rc, line, _ = run(TOOL)
    print("clean tool:  %s  [exit %d]" % (line, rc))
    bad = 0 if rc == 0 else 1
    with tempfile.TemporaryDirectory(prefix="mrplants-") as td:
        todo = []
        for k, (name, old, new) in enumerate(PLANTS):
            n = src.count(old)
            if n != 1:
                print("%-70s ERROR: the plant's old text occurs %d times" % (name, n))
                bad += 1
                continue
            path = os.path.join(td, "plant%d.py" % k)
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(src.replace(old, new))
            todo.append((name, path))
        # PLANT_JOBS=8 runs the plants side by side (the default is one at a time: the cases spawn processes)
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=int(os.environ.get("PLANT_JOBS", "1"))) as pool:
            results = list(pool.map(lambda nm_p: run(nm_p[1]), todo))
        for (name, path), (rc, line, failed) in zip(todo, results):
            red = rc != 0
            print("%-70s %s  %s  first: %s" % (name, "RED  " if red else "GREEN (SURVIVED)", line.split(" tool=")[0], ", ".join(failed[:3])))
            if not red:
                bad += 1
    print("PLANTS total=%d survivors_or_errors=%d" % (len(PLANTS), bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
