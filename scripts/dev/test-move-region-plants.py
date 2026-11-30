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
    ("P01 lexer ignores raw strings", 'elif c in "rbc" and re.match(', 'elif False and c in "rbc" and re.match('),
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
        for name, old, new in PLANTS:
            n = src.count(old)
            if n != 1:
                print("%-70s ERROR: the plant's old text occurs %d times" % (name, n))
                bad += 1
                continue
            path = os.path.join(td, "plant.py")
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(src.replace(old, new))
            rc, line, failed = run(path)
            red = rc != 0
            print("%-70s %s  %s  first: %s" % (name, "RED  " if red else "GREEN (SURVIVED)", line.split(" tool=")[0], ", ".join(failed[:3])))
            if not red:
                bad += 1
    print("PLANTS total=%d survivors_or_errors=%d" % (len(PLANTS), bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
