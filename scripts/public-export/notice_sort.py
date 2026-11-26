#!/usr/bin/env python3
"""Puts the output of `cargo about generate` (ci/public-export/about.hbs) into one canonical order.

    notice_sort.py < generated.md > THIRD_PARTY_NOTICES.md      normalise
    notice_sort.py --check FILE                                 exit 0 when FILE is already canonical
    notice_sort.py --crates FILE                                print "name version" of every crate named in FILE

cargo-about builds its licence list from hash maps: the same crates and licence texts can come out in a different
block order on another run or machine. The canonical form is

  * the summary table rows sorted by count (descending), then by licence name,
  * the licence blocks (`### name (id)` ... closing code fence) sorted by heading, then by their "Used by" list,
    then by their text,
  * the "- crate version (repository)" lines inside a block sorted (byte order),
  * CRLF line ends turned into LF (the repository stores text as LF).

Nothing is added or dropped: normalising a file twice gives the same bytes, and the multiset of blocks is
unchanged. Needs python3 (3.8+), no third-party modules.
"""
import re
import sys

MARK = "## Licence texts and the crates they apply to"


def split(text):
    head, sep, rest = text.partition("\n" + MARK + "\n")
    if not sep:
        raise SystemExit("notice_sort.py: heading %r not found: this is not output of about.hbs" % MARK)
    return head, rest


def sort_table(head):
    lines = head.split("\n")
    out, i = [], 0
    while i < len(lines):
        if lines[i].startswith("|---"):
            out.append(lines[i])
            j = i + 1
            rows = []
            while j < len(lines) and lines[j].startswith("| "):
                rows.append(lines[j])
                j += 1

            def key(r):
                cells = [c.strip() for c in r.strip("|").split("|")]
                return (-int(cells[-1]), cells[0])

            out.extend(sorted(rows, key=key))
            i = j
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def blocks(rest):
    """Splits the part after MARK into blocks; a `### ` line inside a code fence does not start one."""
    res, cur, fence = [], None, False
    for line in rest.split("\n"):
        if not fence and line.startswith("### "):
            if cur is not None:
                res.append(cur)
            cur = [line]
            continue
        if cur is None:
            if line.strip():
                raise SystemExit("notice_sort.py: text before the first block: not output of about.hbs")
            continue
        if line.startswith("```"):
            fence = not fence if line.strip() == "```" or line.startswith("```text") else fence
        cur.append(line)
    if cur is not None:
        res.append(cur)
    return res


def norm_block(b):
    # b = ["### heading", "", "Used by:", "- crate ...", ..., "", "```text", text..., "```", ""]
    try:
        u = b.index("Used by:")
        f = b.index("```text")
    except ValueError:
        raise SystemExit("notice_sort.py: block without 'Used by:' or a text fence: %s" % b[0])
    used = sorted(x for x in b[u + 1:f] if x.startswith("- "))
    body = b[f:]
    while body and body[-1] == "":
        body.pop()
    return (b[0], used, body)


def normalise(text):
    # some crates ship licence files with CRLF line ends; the repository stores text as LF (text eol=lf), so the
    # canonical notice has LF only (a regeneration must equal the committed bytes)
    text = text.replace("\r\n", "\n")
    head, rest = split(text)
    bl = [norm_block(b) for b in blocks(rest)]
    bl.sort(key=lambda t: (t[0], t[1], t[2]))
    out = [sort_table(head).rstrip("\n"), "", MARK]
    for h, used, body in bl:
        out += ["", h, "", "Used by:"] + used + [""] + body
    return "\n".join(out) + "\n"


def crates(text):
    _, rest = split(text)
    res = set()
    for b in blocks(rest):
        for x in b:
            m = re.match(r"^- (\S+) (\S+)( \(.*\))?$", x)
            if m:
                res.add((m.group(1), m.group(2)))
    return sorted(res)


def main(argv):
    if len(argv) == 3 and argv[1] == "--check":
        text = open(argv[2], encoding="utf-8", newline="").read()
        return 0 if normalise(text) == text else 1
    if len(argv) == 3 and argv[1] == "--crates":
        for n, v in crates(open(argv[2], encoding="utf-8", newline="").read()):
            print(n, v)
        return 0
    if len(argv) == 1:
        data = sys.stdin.buffer.read().decode("utf-8")
        sys.stdout.buffer.write(normalise(data).encode("utf-8"))
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
