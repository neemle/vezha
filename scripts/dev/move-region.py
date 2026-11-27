#!/usr/bin/env python3
"""VEZHA-37 throwaway mover: cut WHOLE top-level items out of one Rust file into another, verbatim.

Not part of CI. Python 3 only (no third-party crates). It never edits a line of an item except the two
mechanical changes that a move between modules forces:

  * visibility: a top-level fn / struct / enum / const / static / type / trait / union without `pub` gets
    `pub(crate)`; the named fields of a moved struct (and the tuple fields) and the methods / associated
    consts of an inherent `impl` block get `pub(crate)` (siblings and tests are no longer descendants of
    the module that defined them). Nothing else is touched.
  * `include_str!("x")` / `include_bytes!("x")` with a relative path: the path is prefixed with `../`
    for every directory level the destination is deeper than `src/` (a moved item keeps reading the same file).

Sub-commands (all paths are relative to --src-dir, default `rust-backend/crates/vezha-backend/src`):

  index  FILE                      print `first-last kind name` of every top-level item (1-based lines)
  move   --src FILE --to FILE (--items a,b,c | --first-item A --last-item B) [--compat compat.rs]
         [--header 'use crate::*;'] [--no-vis] [--dry-run]
                                   cut the items from FILE, append them to --to (created when missing),
                                   append `pub(crate) use <module path>::*;` to the compat file (once)
  verify --before DIR --after DIR  the multiset of items (kind, name, sha256 of the text with every
                                   `pub(crate) ` / `pub(super) ` removed and `include_str!` paths normalised)
                                   of ALL .rs files of the two source trees must be identical; exit 1 when not

An item is selected by `name`, `kind:name` (kind = fn struct enum const static type trait impl mod union
macro use) or, for the several impl blocks of one type, `impl:Type#2` (the 2nd, 1-based). A range
(--first-item .. --last-item) takes every item between the two, both included, in file order.
"""
import argparse
import hashlib
import os
import re
import sys

DEFAULT_SRC_DIR = "rust-backend/crates/vezha-backend/src"
VIS = re.compile(r"^pub(\s*\([^)]*\))?\s+")
KW_PREFIX = ("async", "unsafe", "const", "extern", "default")


# ---------------------------------------------------------------------------------------------- lexing
def mask(text):
    """Same length as `text`; comments become spaces and the inside of string / char literals `_`
    (newlines are kept), so brackets, `;` and keywords found in the mask are real code."""
    out = list(text)
    n = len(text)
    i = 0

    def blank(a, b, ch):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = ch

    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, " ")
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j, " ")
            i = j
        elif c in "rbc" and re.match(r'(?:br|rb|r|b|c|cr)(#*)"', text[i:i + 12]) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            m = re.match(r'(?:br|rb|r|b|c|cr)(#*)"', text[i:i + 12])
            prefix = m.group(0)
            hashes = m.group(1)
            raw = "r" in prefix
            j = i + len(prefix)
            if raw:
                close = '"' + hashes
                k = text.find(close, j)
                k = n if k < 0 else k
                blank(j, k, "_")
                i = min(n, k + len(close))
            else:
                k = j
                while k < n and text[k] != '"':
                    k += 2 if text[k] == "\\" else 1
                blank(j, k, "_")
                i = min(n, k + 1)
        elif c == '"':
            k = i + 1
            while k < n and text[k] != '"':
                k += 2 if text[k] == "\\" else 1
            blank(i + 1, k, "_")
            i = min(n, k + 1)
        elif c == "'":
            if i + 1 < n and text[i + 1] == "\\":
                k = i + 3
                while k < n and text[k] != "'":
                    k += 1
                blank(i + 1, k, "_")
                i = min(n, k + 1)
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "'":
                blank(i + 1, i + 2, "_")
                i += 3
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(out)


def skip_attrs(m, pos):
    """Index of the first code character after whitespace and `#[..]` / `#![..]` attributes."""
    n = len(m)
    while True:
        while pos < n and m[pos].isspace():
            pos += 1
        if m.startswith("#", pos) and pos + 1 < n and (m[pos + 1] == "[" or m[pos + 1:pos + 3] == "![") :
            pos = m.index("[", pos)
            depth = 0
            while pos < n:
                if m[pos] == "[":
                    depth += 1
                elif m[pos] == "]":
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            continue
        return pos


HEAD = re.compile(
    r"(?P<vis>pub(?:\s*\([^)]*\))?\s+)?"
    r"(?P<q>(?:(?:async|unsafe|const|extern(?:\s+_+)?|default)\s+)*)"
    r"(?P<kind>(?:fn|struct|enum|trait|union|type|static|const|impl|mod|use|extern\s+crate)\b|macro_rules!)"
    r"(?:\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*))?"
)


def parse_head(m, pos):
    p = skip_attrs(m, pos)
    mt = HEAD.match(m, p)
    if not mt:
        mm = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*!", m[p:p + 80])
        if mm:
            return ("macro", mm.group(1), p, False)
        return ("other", "", p, False)
    kind = mt.group("kind").replace("!", "").strip()
    name = mt.group("name") or ""
    if kind == "impl":
        hm = re.match(r"impl\b([^{;]*)", m[p:p + 600], re.S)
        sig = hm.group(1) if hm else ""
        sig = re.split(r"\bwhere\b", sig)[0].lstrip()
        if sig.startswith("<"):
            d = 0
            for ix, chh in enumerate(sig):
                if chh == "<":
                    d += 1
                elif chh == ">":
                    d -= 1
                    if d == 0:
                        sig = sig[ix + 1:]
                        break
        trait = re.search(r"\bfor\b", sig) is not None
        parts = re.split(r"\bfor\b", sig, maxsplit=1)
        tname = re.sub(r"<.*", "", parts[-1].strip(), flags=re.S).strip().split("::")[-1].strip()
        if trait:
            tr = re.sub(r"<.*", "", parts[0].strip(), flags=re.S).strip().split("::")[-1].strip()
            name = "%s for %s" % (tr, tname)
        else:
            name = tname
        return ("impl", name, p, trait)
    return (kind, name, p, False)


def parse_items(text):
    """List of dict(first, last (inclusive 1-based lines), start, end (char offsets), kind, name, trait)."""
    m = mask(text)
    n = len(m)
    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]

    def line_of(off):
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= off:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    items = []
    pos = 0
    while pos < n:
        # leading blank space belongs to nobody
        q = pos
        # (the ORIGINAL text, not the mask: the leading doc comments and comments of an item move with it)
        while q < n and text[q] in " \t\r\n":
            q += 1
        if q >= n:
            break
        # the item starts at the first line that carries its leading comments / attributes: the previous
        # item's end (pos). Everything up to the first code token is its prefix.
        kind, name, headpos, trait = parse_head(m, pos)
        block_item = kind not in ("const", "static", "type", "use", "extern crate", "other") or (kind == "other")
        depth = 0
        i = headpos
        end = None
        while i < n:
            ch = m[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if ch == "}" and depth == 0 and kind not in ("const", "static", "type", "use", "extern crate", "other"):
                    end = i + 1
                    break
            elif ch == ";" and depth == 0:
                end = i + 1
                break
            i += 1
        if end is None:
            end = n
        # the rest of the line (a trailing comment) belongs to the item
        nl = text.find("\n", end)
        nl = n if nl < 0 else nl
        if text[end:nl].strip() == "" or text[end:nl].lstrip().startswith("//"):
            end = nl
        first_code = q
        items.append({
            "start": first_code, "end": end, "kind": kind, "name": name, "trait": trait,
            "first": line_of(first_code), "last": line_of(max(first_code, end - 1)),
        })
        pos = end
    return items, m


def item_text(text, it):
    return text[it["start"]:it["end"]]


def item_key(it, counts):
    base = (it["kind"], it["name"])
    counts[base] = counts.get(base, 0) + 1
    return base, counts[base]


def select(items, spec):
    """Resolve a selector to an item index. `kind:name`, `name`, `kind:name#n`."""
    nth = 1
    explicit_nth = "#" in spec
    if explicit_nth:
        spec, nn = spec.rsplit("#", 1)
        nth = int(nn)
    kind = None
    if ":" in spec and spec.split(":", 1)[0] in ("fn", "struct", "enum", "const", "static", "type", "trait", "impl", "mod", "union", "macro", "use"):
        kind, spec = spec.split(":", 1)
    hits = [k for k, it in enumerate(items) if it["name"] == spec and (kind is None or it["kind"] == kind)
            and it["kind"] not in ("other",)]
    if kind is None and len(hits) > 1:
        # prefer the unique non-impl item; impl blocks must be asked for explicitly
        non_impl = [k for k in hits if items[k]["kind"] != "impl"]
        if len(non_impl) == 1 and nth == 1:
            return non_impl[0]
    if len(hits) < nth:
        raise SystemExit("move-region: item %r (nth %d) not found" % (spec, nth))
    if len(hits) > 1 and not explicit_nth:
        # two items of one name and kind (a `#[cfg(test)]` twin): never pick silently
        raise SystemExit("move-region: item %r matches %d items (lines %s): say name#n" %
                         (spec, len(hits), ",".join(str(items[k]["first"]) for k in hits)))
    if kind is None and len(hits) > 1 and nth == 1 and len({items[k]["kind"] for k in hits}) > 1:
        raise SystemExit("move-region: item %r is ambiguous (%s): say kind:name" % (spec, sorted({items[k]["kind"] for k in hits})))
    return hits[nth - 1]


# ---------------------------------------------------------------------------------------------- transforms
def add_pub_crate(text, kind, trait):
    """The visibility changes of a move (see the module docstring). Works on the item text."""
    m = mask(text)
    lines = text.split("\n")
    # line start offsets
    starts = []
    off = 0
    for ln in lines:
        starts.append(off)
        off += len(ln) + 1
    # depth at the start of every line (counting brackets of the mask)
    depth_at = []
    d = 0
    li = 0
    for idx, ch in enumerate(m):
        while li < len(starts) and starts[li] == idx:
            depth_at.append(d)
            li += 1
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
    while len(depth_at) < len(lines):
        depth_at.append(d)

    # first code line of the item (after attributes / comments)
    hp = skip_attrs(m, 0)
    hp_line = 0
    for k, s in enumerate(starts):
        if s <= hp:
            hp_line = k

    def vis_line(ln):
        indent = re.match(r"\s*", ln).group(0)
        rest = ln[len(indent):]
        if VIS.match(rest):
            return ln
        return indent + "pub(crate) " + rest

    if kind in ("fn", "struct", "enum", "trait", "union", "type", "static", "const"):
        # the head line: `async fn`, `const fn`, `unsafe fn` have the qualifiers on the same line
        lines[hp_line] = vis_line(lines[hp_line])
    if kind == "struct":
        # named fields at depth 1 of the struct body, tuple fields on the head line
        body_open = m.find("{", hp)
        semi = m.find(";", hp)
        if body_open >= 0 and (semi < 0 or body_open < semi):
            for k in range(hp_line + 1, len(lines)):
                if depth_at[k] != 1:
                    continue
                ln = lines[k]
                if re.match(r"\s*[A-Za-z_][A-Za-z0-9_]*\s*:", ln) or re.match(r"\s*r#[A-Za-z_]+\s*:", ln):
                    lines[k] = vis_line(ln)
            # a struct whose body opens on the head line holds its first field on a later line (rustfmt);
            # `struct X { a: u8 }` on one line is not changed (none exists in this code base)
        else:
            hl = lines[hp_line]
            # the field list follows `struct Name` (the head line may start with `pub(crate)`)
            mt = re.search(r"\bstruct\s+\w+(?:<[^>]*>)?\s*\(([^)]*)\)", hl)
            if mt:
                inner = mt.group(1)
                parts = [p for p in inner.split(",")]
                newp = []
                for p in parts:
                    ps = p.strip()
                    if ps == "" or VIS.match(ps):
                        newp.append(p)
                    else:
                        lead = p[:len(p) - len(p.lstrip())]
                        newp.append(lead + "pub(crate) " + ps)
                lines[hp_line] = hl[:mt.start(1)] + ",".join(newp) + hl[mt.end(1):]
    if kind == "impl" and not trait:
        for k in range(hp_line + 1, len(lines)):
            if depth_at[k] != 1:
                continue
            ln = lines[k]
            if re.match(r"\s*(?:(?:async|unsafe|const|extern(?:\s+\"[^\"]*\")?)\s+)*(?:fn|const|type)\b", ln):
                lines[k] = vis_line(ln)
    return "\n".join(lines)


def fix_include_paths(text, extra_up):
    if extra_up <= 0:
        return text
    pre = "../" * extra_up

    def repl(mt):
        path = mt.group(2)
        if path.startswith("/") or path.startswith("../") or "env!" in mt.group(0):
            return mt.group(0) if path.startswith("/") else mt.group(1) + '"' + pre + path + '"' + mt.group(3)
        return mt.group(1) + '"' + pre + path + '"' + mt.group(3)

    return re.sub(r'(include_(?:str|bytes)!\(\s*)"([^"]+)"(\s*\))', repl, text)


def depth_below_src(rel):
    return rel.replace("\\", "/").count("/")


def mod_path(rel):
    p = rel.replace("\\", "/")
    p = re.sub(r"\.rs$", "", p)
    if p.endswith("/mod"):
        p = p[:-4]
    return "::".join(p.split("/"))


# ---------------------------------------------------------------------------------------------- commands
def read(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def cmd_index(a):
    text = read(os.path.join(a.src_dir, a.file))
    items, _ = parse_items(text)
    for it in items:
        print("%d-%d %s %s" % (it["first"], it["last"], it["kind"], it["name"]))


def cmd_move(a):
    src_path = os.path.join(a.src_dir, a.src)
    text = read(src_path)
    items, _ = parse_items(text)
    chosen = []
    if a.items:
        for spec in [s.strip() for s in a.items.split(",") if s.strip()]:
            chosen.append(select(items, spec))
    elif a.first_item and a.last_item:
        lo, hi = select(items, a.first_item), select(items, a.last_item)
        if lo > hi:
            raise SystemExit("move-region: --first-item is after --last-item")
        chosen = [k for k in range(lo, hi + 1) if items[k]["kind"] not in ("use",) or a.with_use]
    else:
        raise SystemExit("move-region: --items or --first-item/--last-item")
    if len(set(chosen)) != len(chosen):
        raise SystemExit("move-region: an item is selected twice")
    if a.skip:
        skip = {select(items, s.strip()) for s in a.skip.split(",") if s.strip()}
        chosen = [k for k in chosen if k not in skip]
    for k in chosen:
        if items[k]["kind"] in ("mod", "use", "other") and not a.force_kind:
            raise SystemExit("move-region: refusing to move a %s item (%s %s, line %d): pass --force-kind" %
                             (items[k]["kind"], items[k]["kind"], items[k]["name"], items[k]["first"]))
    chosen_sorted = sorted(chosen)
    extra_up = depth_below_src(a.to)
    pieces = []
    for k in chosen_sorted:
        it = items[k]
        body = item_text(text, it)
        if not a.no_vis:
            body = add_pub_crate(body, it["kind"], it["trait"])
        body = fix_include_paths(body, extra_up - depth_below_src(a.src))
        pieces.append(body)
    # remove from the source (from the end); the newline runs at the splice point are normalised to one blank line
    new_text = text
    for k in reversed(chosen_sorted):
        it = items[k]
        left, right = new_text[:it["start"]], new_text[it["end"]:]
        left_core = left.rstrip("\n")
        right_core = right.lstrip("\n")
        sep = "" if not left_core else ("\n" if not right_core else "\n\n")
        new_text = left_core + sep + right_core
    dest_path = os.path.join(a.src_dir, a.to)
    existing = read(dest_path) if os.path.exists(dest_path) else ""
    header = a.header
    if existing.strip() == "" or existing.lstrip().startswith("//") and "\n" not in existing.strip().replace("\r", "") :
        base = existing.rstrip("\n") + ("\n\n" if existing.strip() else "")
    else:
        base = existing.rstrip("\n") + "\n\n"
    if base.strip() == "" or (header and header not in base):
        base = (base if base.strip() else "") + (header + "\n\n" if header else "")
    out = base + "\n\n".join(p.rstrip("\n") for p in pieces) + "\n"
    print("move-region: %d items, %d lines: %s -> %s" % (len(pieces), sum(p.count("\n") + 1 for p in pieces), a.src, a.to))
    if a.dry_run:
        return
    write(src_path, new_text)
    write(dest_path, out)
    if a.compat:
        cpath = os.path.join(a.src_dir, a.compat)
        ctext = read(cpath) if os.path.exists(cpath) else ""
        line = "pub(crate) use crate::%s::*;" % mod_path(a.to)
        if line not in ctext:
            ctext = ctext.rstrip("\n") + ("\n\n" if ctext.strip() else "") + "#[allow(unused_imports)]\n" + line + "\n"
            write(cpath, ctext)


def loosen(body):
    """rustfmt-proof text: whitespace outside string / char literals dropped, trailing commas dropped."""
    m = mask(body)
    out = [ch for ch, mc in zip(body, m) if not (ch.isspace() and mc.isspace())]
    return re.sub(r",(?=[)\]}])", "", "".join(out))


def tree_items(root, loose=False):
    res = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in ("target", ".git")]
        for f in sorted(fn):
            if not f.endswith(".rs"):
                continue
            text = read(os.path.join(dp, f))
            items, _ = parse_items(text)
            for it in items:
                # (VEZHA-37 H7-H10: unnamed `other` items, such as a `tokio::task_local!` block, are hashed too)
                if it["kind"] == "use" or (it["kind"] == "mod" and item_text(text, it).rstrip().endswith(";")):
                    continue
                if it["kind"] == "other" and not mask(item_text(text, it)).strip():
                    continue  # a comment-only file header (the scaffold stubs of H0)
                body = item_text(text, it)
                norm = re.sub(r"\bpub\((?:crate|super)\)\s+", "", body)
                norm = re.sub(r'(include_(?:str|bytes)!\(\s*)"(?:\.\./)+', r'\1"', norm)
                if loose:
                    norm = loosen(norm)
                key = (it["kind"], it["name"], hashlib.sha256(norm.encode()).hexdigest())
                res.setdefault(key, []).append(os.path.relpath(os.path.join(dp, f), root).replace("\\", "/"))
    return res


def cmd_verify(a):
    b, c = tree_items(a.before, a.loose), tree_items(a.after, a.loose)
    bad = 0
    for key in sorted(set(b) | set(c)):
        nb, nc = len(b.get(key, [])), len(c.get(key, []))
        if nb != nc:
            bad += 1
            print("DIFF %s %s %s: before %d (%s) after %d (%s)" % (key[0], key[1], key[2][:12], nb, ",".join(b.get(key, [])), nc, ",".join(c.get(key, []))))
    tb = sum(len(v) for v in b.values())
    tc = sum(len(v) for v in c.values())
    print("verify: before %d items, after %d items, %d differing" % (tb, tc, bad))
    sys.exit(1 if bad else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src-dir", default=DEFAULT_SRC_DIR)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("index")
    p.add_argument("file", nargs="?", default="main.rs")
    p.set_defaults(fn=cmd_index)
    p = sub.add_parser("move")
    p.add_argument("--src", default="main.rs")
    p.add_argument("--to", required=True)
    p.add_argument("--items")
    p.add_argument("--first-item")
    p.add_argument("--last-item")
    p.add_argument("--skip")
    p.add_argument("--compat", default="compat.rs")
    p.add_argument("--header", default="use crate::*;")
    p.add_argument("--no-vis", action="store_true")
    p.add_argument("--with-use", action="store_true")
    p.add_argument("--force-kind", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_move)
    p = sub.add_parser("verify")
    p.add_argument("--before", required=True)
    p.add_argument("--after", required=True)
    p.add_argument("--loose", action="store_true", help="ignore whitespace outside literals and trailing commas (after rustfmt)")
    p.set_defaults(fn=cmd_verify)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
