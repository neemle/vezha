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

Inside ONE impl block (VEZHA-37 G1g, step d0 of the AgentHub cut; the item mover cuts whole items, the item
verifier cannot see inside an `impl`). Test: `python3 scripts/dev/test-move-region.py` (not CI), plants:
`test-move-region-plants.py`. `--impl` is the impl head text ("impl AgentHub", whitespace-insensitive, attributes
and docs above it not part of it) or `impl:Type`; a trailing `#n` / `--nth n` picks the nth matching block.

  methods       --src FILE --impl HEAD [--spec S] [--brief] [--blocks-of GROUP]
                  list the blocks and their members (index, lines, kind, name, group); --blocks-of prints the mover
                  selectors `impl:Type#k,..` of the blocks that hold only the members of that group (a spec that
                  names its methods, no ranges): the argument of the mover's --items for one slice
  split-impl    --src FILE --impl HEAD (--spec S | --group G=a,b..c ... [--rest-group R] | --at NAME ... | --every)
                [--regroup --order-out FILE] [--dry-run]
                  one block per RUN of equal groups in file order (default: no method moves), or with --regroup one
                  block per group (members move; the original order goes to --order-out). Each new block is
                  `<text above the first block's `{`, verbatim: attributes, docs, head, where clause> {` .. `}`:
                  the ONLY change to the file is the inserted `}` EOL EOL `<head>{` EOL at each cut. The unit of a
                  member = the blank lines, comment lines, doc comments and attributes above it plus its own lines;
                  a trailing comment on its last line; the comments before the closing `}` stay with the last member.
                  Associated `const` / `type` are members (addressable by name); a macro invocation in the body
                  (it may generate methods), a trait impl, duplicate member names (cfg twins), code sharing a line
                  with `{` / `}` / another member, an unterminated literal, a bracket mismatch, a const-generic `{..}`
                  in the head, an unknown / twice-listed / unlisted name are REFUSALS: exit 2, NOTHING written. The
                  result is verified before the atomic write (temp file + os.replace): the blocks hold exactly the
                  planned members, the head and closing are verbatim, no other item changed, verify-methods says 0
                  differing and merge-impl gives back the ORIGINAL BYTES. A unit keeps the blank lines that open it,
                  so a new block starts with a blank line after `{`, which rustfmt removes: --tidy moves those blank
                  lines into the gap between the blocks instead (`}` EOL*(n+1) `<head>{`), the result is
                  rustfmt-clean and merge-impl --tidy is its exact inverse (a whitespace-only blank line refuses).
                  A second run with the same spec meets
                  several blocks of the head and is a refusal (say --nth); the second run never changes the file.
  merge-impl    --src FILE --impl HEAD [--nth K] [--count N] [--order FILE | --order-names a,b,c] [--dry-run]
                  the inverse: the run of ADJACENT blocks (exactly one blank line between, same head text, same closing)
                  becomes one block again; --order puts the members back in their original order (after --regroup).
  set-vis       --src FILE --impl HEAD --names a,b [--vis pub(super)] [--replace] [--skip-missing]
                  the visibility word before named members of every block of the head (a separate step from the move)
  verify-methods --before FILE|DIR --after FILE|DIR [--impl HEAD] [--allow-visibility] [--ignore-order] [--loose]
                 [--skip-unreadable] [--expect-methods N]
                  the multiset of (impl head, member name, text) of every top-level impl block of the two states;
                  the head carries the attributes above the impl (`#[cfg(test)]`); the text is the member unit with
                  whitespace OUTSIDE string / char literals collapsed per line (a line break stays: a `//` comment
                  ends there; the inside of a literal, a multi-line one too, is compared byte for byte, CRLF = LF);
                  comment words, doc lines, attributes and visibility are all part of it. Exit 0 = no difference,
                  1 = a difference (CHANGED / REMOVED / ADDED / ORDER / VISIBILITY lines), 2 = unreadable input or
                  nothing to compare (the BEFORE state holds no impl member: a typo of --impl; --expect-methods N:
                  both states must hold exactly N members). --allow-visibility: a member that differs ONLY in its
                  visibility word is listed and not counted; --ignore-order: for blocks moved between files.
Every impl command ends with a `SUMMARY <command> status=ok key=value ...` line. Exit 2 = refused (nothing written),
exit 3 = an internal error of the tool (never exit 1: that is a verify-methods difference). Every file is written by
a temp file beside it + fsync + os.replace (a symlink is followed, the mode bits are kept, a file that changed since
it was read is not overwritten, the directory is fsynced); the item mover writes the destination first.

An item is selected by `name`, `kind:name` (kind = fn struct enum const static type trait impl mod union
macro use) or, for the several impl blocks of one type, `impl:Type#2` (the 2nd, 1-based). A range
(--first-item .. --last-item) takes every item between the two, both included, in file order.
"""
import argparse
import shutil
import tempfile
import hashlib
import os
import re
import sys

DEFAULT_SRC_DIR = "rust-backend/crates/vezha-backend/src"
VIS = re.compile(r"^pub(\s*\([^)]*\))?\s+")
KW_PREFIX = ("async", "unsafe", "const", "extern", "default")


# ---------------------------------------------------------------------------------------------- lexing
SHEBANG_ATTR = re.compile(r"\s*\[")
# the prefix of a raw / byte / C string literal; matched at the position, so any number of `#` (up to 255) works
STRING_PREFIX = re.compile(r'(?:br|rb|r|b|c|cr)(#*)"')


def file_prefix_end(text):
    """Offset where the code of a file starts: after a UTF-8 BOM and a `#!` shebang line (not `#![attr]`): rustc
    ignores both, so a file that starts with one must still have its first item read (QA F4)."""
    p = 1 if text.startswith("\ufeff") else 0
    if text.startswith("#!", p) and not SHEBANG_ATTR.match(text, p + 2):
        nl = text.find("\n", p)
        return len(text) if nl < 0 else nl
    return p


def mask(text, info=None):
    """Same length as `text`; comments become spaces and the inside of string / char literals `_`
    (newlines are kept), so brackets, `;` and keywords found in the mask are real code.

    `info` (optional dict, used by split-impl / merge-impl / verify-methods): `info["comment_nl"]` receives the
    offsets of the newlines that sit INSIDE a block comment (a line boundary there is not a line boundary of the
    code), `info["unterminated"]` is set when a string, raw string, char escape or block comment runs to the
    end of the text (a lexer ambiguity: the tools refuse)."""
    out = list(text)
    n = len(text)
    i = 0
    if info is not None:
        info.setdefault("comment_nl", set())
        info.setdefault("unterminated", False)
        info.setdefault("lit", [])  # (a, b) spans of the INTERIOR of every string / char literal (QA F1)

    def blank(a, b, ch):
        if ch == "_" and info is not None:
            info["lit"].append((a, min(b, n)))
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = ch
            elif info is not None and ch == " ":
                info["comment_nl"].add(k)

    def unterminated():
        if info is not None:
            info["unterminated"] = True

    i = file_prefix_end(text)  # a BOM and a shebang line are not code (QA F4)
    for k in range(min(i, n)):
        if text[k] != "\ufeff" and out[k] != "\n":
            out[k] = " "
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
            if depth:
                unterminated()
            blank(i, j, " ")
            i = j
        elif c in "rbc" and STRING_PREFIX.match(text, i) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            m = STRING_PREFIX.match(text, i)
            prefix = m.group(0)
            hashes = m.group(1)
            raw = "r" in prefix
            j = i + len(prefix)
            if raw:
                close = '"' + hashes
                k = text.find(close, j)
                if k < 0:
                    unterminated()
                k = n if k < 0 else k
                blank(j, k, "_")
                i = min(n, k + len(close))
            else:
                k = j
                while k < n and text[k] != '"':
                    k += 2 if text[k] == "\\" else 1
                if k >= n:
                    unterminated()
                blank(j, k, "_")
                i = min(n, k + 1)
        elif c == '"':
            k = i + 1
            while k < n and text[k] != '"':
                k += 2 if text[k] == "\\" else 1
            if k >= n:
                unterminated()
            blank(i + 1, k, "_")
            i = min(n, k + 1)
        elif c == "'":
            if i + 1 < n and text[i + 1] == "\\":
                k = i + 3
                while k < n and text[k] != "'":
                    k += 1
                if k >= n:
                    unterminated()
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
    r"(?P<q>(?:(?:async|unsafe|const|extern(?:\s+\"_*\")?|default)\s+)*)"  # the mask turns "C" into "_" (QA F11)
    r"(?P<kind>(?:fn|struct|enum|trait|union|type|static|const|impl|mod|use|extern\s+crate)\b|macro_rules!)"
    r"(?:\s*(?P<name>[^\W\d]\w*))?"  # unicode identifiers (QA F2: `fn gr\u00f6\u00dfe` was named `gr`)
)


FOREIGN_BLOCK = re.compile(r"(?:unsafe\s+)?extern(?:\s+\"_*\")?\s*\{")


def parse_head(m, pos):
    p = skip_attrs(m, pos)
    mt = HEAD.match(m, p)
    if not mt:
        # (QA F11: also a path, `tokio::task_local! { .. }`: it was an unnamed `other` item that ran on to the next
        # `;` and swallowed the impl blocks after it, 5 files of this crate have one)
        mm = re.match(r"([A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*!", m[p:p + 120])
        if mm:
            return ("macro", re.sub(r"\s+", "", mm.group(1)), p, False)
        if FOREIGN_BLOCK.match(m, p):
            return ("extern", "", p, False)  # `extern "C" { .. }`: ends at its `}` (QA F11)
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
    pos = file_prefix_end(text)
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
    """The text of a file, bytes kept (no newline translation). A file that cannot be read or is not UTF-8 is a
    REFUSAL (exit 2, nothing written), not a traceback: a crash has exit 1, which verify-methods uses for
    `a difference` (QA F7)."""
    try:
        with open(path, "r", encoding="utf-8", newline="") as fh:
            return fh.read()
    except UnicodeDecodeError as ex:
        raise Refusal("%s is not valid UTF-8 (%s)" % (path, ex.reason))
    except OSError as ex:
        raise Refusal("cannot read %s: %s" % (path, ex.strerror or ex))


def write(path, text, expect=None):
    """Create the directory and write the file ATOMICALLY (QA F8: the item mover used to write the source and
    the destination in place, one after the other: a crash between them lost the moved items)."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        atomic_write(path, text, expect)
    except OSError as ex:
        raise Refusal("write failed: %s (%s)" % (ex, path))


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
    # QA F8: every write is atomic and the DESTINATION goes first: a crash between the two leaves the moved items
    # in both files (a duplicate the compiler names), never in neither
    write(dest_path, out, expect=existing if os.path.exists(dest_path) else None)
    write(src_path, new_text, expect=text)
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
    # QA F10: os.walk of a path that is not a directory yields nothing: a typo compared two empty trees and said
    # `0 differing` (exit 0)
    for label, path in (("--before", a.before), ("--after", a.after)):
        if not os.path.isdir(path):
            refuse("%s %s is not a directory (a source tree is compared)" % (label, path))
    b, c = tree_items(a.before, a.loose), tree_items(a.after, a.loose)
    if not b:
        refuse("the BEFORE tree %s holds no item in any .rs file: nothing to compare" % a.before)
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


# ---------------------------------------------------------------------------------------------- impl members
# (VEZHA-37 G1g, step d0 of the AgentHub cut) split-impl / merge-impl / verify-methods / methods: the tools that
# work INSIDE one `impl` block, which the item mover (whole top-level items) and the item verifier cannot see.
class Refusal(Exception):
    """A refusal of split-impl / merge-impl / verify-methods: exit 2, nothing written."""


def refuse(msg):
    raise Refusal(msg)


def norm_ws(s):
    return re.sub(r"\s+", " ", s).strip()


MEMBER_HEAD = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:default|const|async|unsafe|safe)\s+|extern(?:\s+\"_*\")?\s+)*"
    r"(?P<kind>fn|const|type)\s+(?:r#)?(?P<name>[^\W\d]\w*)"  # unicode identifiers (QA F2)
)
VIS_WORD = re.compile(r"pub(?:\s*\([^)]*\))?\s+")


def line_of(text, off):
    return text.count("\n", 0, off) + 1


def line_end(text, info, pos):
    """(excl, incl) of the line that holds offset `pos`: `excl` is the start of its terminator (`\\r\\n` or
    `\\n`), `incl` the offset after it. A newline inside a block comment is not a line end."""
    nl = pos
    while True:
        nl = text.find("\n", nl)
        if nl < 0:
            return len(text), len(text)
        if nl in info["comment_nl"]:
            nl += 1
            continue
        break
    excl = nl - 1 if nl > pos and text[nl - 1] == "\r" else nl
    return excl, nl + 1


def find_body_open(m, p):
    """Offset of the `{` that opens the impl body (a `{` inside `<..>` / `(..)` of the head, a const-generic
    argument, is skipped); -1 when a `;` comes first."""
    paren = ang = brace = 0
    for i in range(p, len(m)):
        ch = m[i]
        if ch in "([":
            paren += 1
        elif ch in ")]":
            paren -= 1
        elif ch == "<":
            ang += 1
        elif ch == ">":
            if m[i - 1] != "-":
                ang = max(0, ang - 1)
        elif ch == "{":
            if paren == 0 and ang == 0 and brace == 0:
                return i
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == ";" and paren == 0 and ang == 0 and brace == 0:
            return -1
    return -1


PAIRS = {")": "(", "]": "[", "}": "{"}


def match_close(m, op, text):
    """Offset of the `}` that matches the `{` at `op`, checking every bracket pair on the way."""
    stack = []
    for i in range(op, len(m)):
        ch = m[i]
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != PAIRS[ch]:
                refuse("lexer ambiguity: mismatched %r at line %d" % (ch, line_of(text, i)))
            stack.pop()
            if not stack:
                return i
    refuse("lexer ambiguity: the `{` at line %d is never closed" % line_of(text, op))


def scan_member_end(m, p, limit, kind):
    """Offset just after the member whose code starts at `p` (after attributes)."""
    depth = 0
    i = p
    while i < limit:
        ch = m[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if ch == "}" and depth == 0 and kind == "fn":
                return i + 1
        elif ch == ";" and depth == 0:
            return i + 1
        i += 1
    return -1


def scan_members(text, m, info, body, limit):
    """The members of one impl body [body, limit): kind, name, the UNIT (leading blank lines, comment lines, doc
    comments and attributes up to the member's last line, including a trailing comment on that line) and flags."""
    members = []
    pos = body
    ustart = body
    while True:
        q = pos
        while q < limit and m[q].isspace():
            q += 1
        if q >= limit:
            break
        p2 = skip_attrs(m, q)
        hm = MEMBER_HEAD.match(m, p2)
        if not hm:
            mm = re.match(r"[A-Za-z_][\w:]*\s*!", m[p2:p2 + 120])
            if mm:
                refuse("line %d: a macro invocation (%s) in the impl body: it may generate methods the tool cannot see" %
                       (line_of(text, p2), mm.group(0).strip()))
            refuse("line %d: an impl member the tool cannot place (%r)" % (line_of(text, p2), text[p2:p2 + 40]))
        e = scan_member_end(m, p2, limit, hm.group("kind"))
        if e < 0:
            refuse("line %d: member %s has no end inside the impl body" % (line_of(text, p2), hm.group("name")))
        excl, incl = line_end(text, info, e)
        shared = bool(m[e:excl].strip()) or incl > limit
        uend = e if shared else incl
        members.append({
            "kind": hm.group("kind"), "name": hm.group("name"), "ustart": ustart, "uend": uend,
            "cstart": q, "cend": e, "shared": shared, "line": line_of(text, q),
        })
        ustart = uend
        pos = uend
    if members:
        members[-1]["uend"] = limit  # trailing comments / blank lines before the closing brace belong to the last unit
    return members


def light_impls(text):
    """For every top-level impl item: its head and body brace (cheap: no member scan). Refuses an unterminated
    literal or comment anywhere in the file."""
    info = {}
    m = mask(text, info)
    if info["unterminated"]:
        refuse("lexer ambiguity: an unterminated string, raw string, char or block comment in the file")
    items, _ = parse_items(text)
    out = []
    for k, it in enumerate(items):
        if it["kind"] == "other" and re.search(r"\bimpl\b", m[it["start"]:it["end"]]):
            # QA F11: an item the parser cannot classify runs on to the next `;` and swallows what follows: when an
            # impl is in there the verifier would silently not see it (`0 differing`), so this is a refusal
            refuse("line %d: an item the parser cannot classify (%r) swallows an `impl`: the impl blocks of this file "
                   "cannot be read" % (it["first"], text[it["start"]:it["start"] + 30]))
        if it["kind"] != "impl":
            continue
        p = skip_attrs(m, it["start"])
        op = find_body_open(m, p)
        out.append({"index": k, "item": it, "p": p, "op": op, "head": norm_ws(text[p:op]) if op >= 0 else "",
                    "trait": it["trait"], "name": it["name"]})
    return items, m, info, out


def analyse_impl(text, m, info, lb):
    """Full analysis of one impl block: prefix, head terminator, closing line, members, layout flags."""
    it = lb["item"]
    op = lb["op"]
    if op < 0:
        refuse("line %d: impl without a body" % it["first"])
    cb = match_close(m, op, text)
    if not (cb + 1 <= it["end"] <= line_end(text, info, cb + 1)[1]):
        refuse("lexer ambiguity: the item parser and the brace matcher disagree on the end of the impl at line %d "
               "(a `{`..`}` in the head, e.g. a const-generic argument?)" % it["first"])
    start = it["start"]
    excl, incl = line_end(text, info, op + 1)
    shared_head = bool(text[op + 1:excl].strip())
    eol = text[excl:incl] if not shared_head else ""
    ls = text.rfind("\n", 0, cb) + 1
    shared_close_pre = bool(text[ls:cb].strip())
    cl = cb if shared_close_pre else ls
    cend_excl, _ = line_end(text, info, cb + 1)
    shared_close = shared_close_pre or bool(m[cb + 1:cend_excl].strip())
    body = op + 1 if shared_head else incl
    if cl < body:  # `{` and `}` on one line: the layout flags below refuse a split, verify-methods reads it
        body = cl = op + 1
    members = scan_members(text, m, info, body, cl)
    layout = []
    if shared_head:
        layout.append("code or a comment follows the opening `{` on its line")
    if shared_close:
        layout.append("the closing `}` shares its line with code")
    if not eol:
        layout.append("the impl head line has no line terminator")
    for mem in members:
        if mem["shared"]:
            layout.append("member %s (line %d) shares its line with other code" % (mem["name"], mem["line"]))
    return {
        "index": lb["index"], "start": start, "op": op, "cb": cb, "body": body, "cl": cl, "end": cend_excl,
        "prefix": text[start:op], "eol": eol, "closing": text[cl:cend_excl], "head": lb["head"],
        "trait": lb["trait"], "members": members, "layout": layout, "first": it["first"],
        "head_text": text[start:body],
    }


def sel_matches(lb, sel):
    """`impl:Name` (the mover's selector, Name = the type, or `Trait for Type`) or the head text
    (whitespace-insensitive, a trailing `{` ignored)."""
    if sel.startswith("impl:"):
        return lb["name"] == sel[5:]
    want = norm_ws(sel.rstrip().rstrip("{"))
    return lb["head"] == want


def split_sel(sel, nth):
    """`impl:Name#2` / `impl Head#2`: the trailing `#n` is the nth matching block (the mover's notation)."""
    mt = re.match(r"^(.*)#(\d+)$", sel)
    if mt:
        return mt.group(1), int(mt.group(2))
    return sel, nth


def select_impl_blocks(text, sel):
    items, m, info, lights = light_impls(text)
    cands = [lb for lb in lights if sel_matches(lb, sel)]
    if not cands:
        refuse("no top-level impl block matches %r" % sel)
    return items, m, info, cands


# ---------------------------------------------------------------------------------------------- split spec
def parse_spec(text):
    """-> (impl head or None, rest group or None, [(group, [tokens])]). Lines: `impl: HEAD`, `rest-group: NAME`,
    `NAME: tokens` (tokens = method names and `a..b` ranges, separated by blanks or commas, a line that starts with
    blanks continues the previous `NAME:`), `#` comments."""
    impl = rest = None
    groups = []
    cur = None
    for ln_no, raw in enumerate(text.splitlines(), 1):
        ln = raw.split("#", 1)[0].rstrip()
        if not ln.strip():
            continue
        if raw[0] in " \t" and cur is not None:
            cur[1].extend(t for t in re.split(r"[\s,]+", ln.strip()) if t)
            continue
        mt = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$", ln)
        if not mt:
            refuse("spec line %d: expected `name: methods` (%r)" % (ln_no, raw))
        key, val = mt.group(1), mt.group(2)
        if key == "impl":
            impl = val.strip()
            cur = None
        elif key == "rest-group":
            rest = val.strip()
            cur = None
        else:
            cur = (key, [t for t in re.split(r"[\s,]+", val.strip()) if t])
            groups.append(cur)
    return impl, rest, groups


def resolve_labels(members, groups, rest, ats, every):
    """One label per member (a group name, or a block number for --at / --every)."""
    names = [mm["name"] for mm in members]
    count = len(members)
    if every:
        return ["m%d" % i for i in range(count)]
    if ats:
        label = [None] * count
        cuts = []
        for a in ats:
            if a not in names:
                refuse("--at names a method the block does not have: %r" % a)
            if names.count(a) > 1:
                refuse("--at %r: the name occurs %d times in the block" % (a, names.count(a)))
            i = names.index(a)
            if i == 0:
                refuse("--at %r: cutting before the first member makes an empty block" % a)
            if i in cuts:
                refuse("--at %r given twice" % a)
            cuts.append(i)
        cur = 0
        for i in range(count):
            if i in cuts:
                cur += 1
            label[i] = "b%d" % cur
        return label
    if not groups:
        refuse("no group spec: give --spec, --group, --at or --every")
    label = [None] * count
    seen_groups = [g for g, _ in groups]
    if rest and rest in seen_groups:
        refuse("--rest-group %r is also a named group" % rest)
    unknown = []
    for g, tokens in groups:
        if not tokens:
            refuse("group %r has no methods" % g)
        for tok in tokens:
            if ".." in tok:
                a, b = tok.split("..", 1)
                if a not in names or b not in names:
                    unknown.extend(x for x in (a, b) if x not in names)
                    continue
                if names.count(a) > 1 or names.count(b) > 1:
                    refuse("range %r: an end occurs twice in the block" % tok)
                ia, ib = names.index(a), names.index(b)
                if ia > ib:
                    refuse("range %r runs backwards (%s is after %s in the block)" % (tok, a, b))
                idxs = range(ia, ib + 1)
            else:
                if tok not in names:
                    unknown.append(tok)
                    continue
                if names.count(tok) > 1:
                    refuse("method %r occurs %d times in the block (cfg-gated twin or macro): the spec cannot say which" %
                           (tok, names.count(tok)))
                idxs = [names.index(tok)]
            for i in idxs:
                if label[i] is not None:
                    refuse("method %r is listed twice (in %r and %r)" % (names[i], label[i], g))
                label[i] = g
    if unknown:
        refuse("the spec names methods the block does not have: %s" % ", ".join(sorted(set(unknown))))
    left = [names[i] for i in range(count) if label[i] is None]
    if left:
        if not rest:
            refuse("%d methods are in no group (give --rest-group): %s" % (len(left), ", ".join(left[:12]) + (" ..." if len(left) > 12 else "")))
        label = [rest if lab is None else lab for lab in label]
    return label


def check_block_for_split(text, blk):
    if blk["trait"]:
        refuse("line %d: %r is a trait impl: two impl blocks of one trait for one type conflict, it cannot be split" %
               (blk["first"], blk["head"]))
    if blk["layout"]:
        refuse("line %d: %s" % (blk["first"], "; ".join(blk["layout"])))
    if not blk["members"]:
        refuse("line %d: the impl has no members" % blk["first"])
    names = [mm["name"] for mm in blk["members"]]
    d = sorted({n for n in names if names.count(n) > 1})
    if d:
        refuse("duplicate member names in the block (a cfg-gated twin?): %s" % ", ".join(d))


def build_blocks(blk, labels, regroup):
    """[(label, [member indices])] in output order."""
    order = []
    if regroup:
        for i, lab in enumerate(labels):
            if lab not in [o[0] for o in order]:
                order.append((lab, []))
            for o in order:
                if o[0] == lab:
                    o[1].append(i)
    else:
        for i, lab in enumerate(labels):
            if order and order[-1][0] == lab:
                order[-1][1].append(i)
            else:
                order.append((lab, [i]))
    return order


def split_impl_text(text, sel, groups=None, rest=None, ats=None, every=False, regroup=False, nth=None, tidy=False):
    """-> (new_text, info). Pure: raises Refusal, never writes."""
    sel, nth = split_sel(sel, nth)
    if regroup and (ats or every):
        refuse("--regroup needs named groups")
    items, m, info, cands = select_impl_blocks(text, sel)
    if nth is None:
        if len(cands) > 1:
            refuse("%d impl blocks match %r (lines %s): say --nth K (a second split with the same spec lands here: "
                   "the blocks already exist)" % (len(cands), sel, ", ".join(str(c["item"]["first"]) for c in cands)))
        lb = cands[0]
    else:
        if nth < 1 or nth > len(cands):
            refuse("--nth %d: only %d blocks match %r" % (nth, len(cands), sel))
        lb = cands[nth - 1]
    blk = analyse_impl(text, m, info, lb)
    check_block_for_split(text, blk)
    members = blk["members"]
    labels = resolve_labels(members, groups, rest, ats, every)
    blocks = build_blocks(blk, labels, regroup)
    if len(blocks) < 2:
        refuse("the spec yields one block: nothing to split (a no-op)")
    eol = blk["eol"]
    prefix = blk["prefix"]
    closing = blk["closing"]

    def unit_texts(idxs):
        return [text[members[i]["ustart"]:members[i]["uend"]] for i in idxs]

    def body_of(idxs):
        return "".join(unit_texts(idxs))

    pieces = []
    bodies = []
    for bi, (lab, idxs) in enumerate(blocks):
        parts = unit_texts(idxs)
        if bi == 0:
            pieces.append(blk["head_text"])
        else:
            n = 1
            if tidy:
                # the blank lines that open the unit become the gap between the blocks (rustfmt drops a blank line
                # after `{`): `}` EOL*(n+1) `<head>{`; merge-impl --tidy puts them back
                n = 0
                while parts[0].startswith(eol, n * len(eol)):
                    n += 1
                parts[0] = parts[0][n * len(eol):]
                if re.match(r"[ \t]*\r?\n", parts[0]):
                    refuse("--tidy: the member %s (line %d) starts with a whitespace-only or odd-terminator line" %
                           (members[idxs[0]]["name"], members[idxs[0]]["line"]))
            pieces.append(eol * (n + 1) + prefix + "{" + eol)
        bodies.append("".join(parts))
        pieces.append(bodies[-1])
        pieces.append(closing)
    new_text = text[:blk["start"]] + "".join(pieces) + text[blk["end"]:]
    orig_order = [mm["name"] for mm in members]
    inf = {
        "blocks": [{"label": lab, "methods": [members[i]["name"] for i in idxs],
                    "lines": (bodies[bi] + closing).count("\n") + prefix.count("\n") + 2}
                   for bi, (lab, idxs) in enumerate(blocks)],
        "members": len(members), "groups": len({lab for lab, _ in blocks}), "first_block": cands.index(lb) + 1,
        "order": orig_order, "lines_before": text[blk["start"]:blk["end"]].count("\n") + 1,
        "lines_after": "".join(pieces).count("\n") + 1, "regroup": regroup,
    }
    # ---- verification of the result, before anything is written
    verify_split_result(text, new_text, sel, lb, blk, blocks, members, regroup, inf, tidy)
    return new_text, inf


def verify_split_result(text, new_text, sel, lb, blk, blocks, members, regroup, inf, tidy=False):
    k = len(blocks)
    items2, m2, info2, cands2 = select_impl_blocks(new_text, sel)
    start_idx = lb["index"]
    run = [c for c in cands2 if start_idx <= c["index"] < start_idx + k]
    if len(run) != k:
        refuse("self-check: expected %d blocks at the cut, found %d" % (k, len(run)))
    new_blocks = [analyse_impl(new_text, m2, info2, c) for c in run]
    for (lab, idxs), nb in zip(blocks, new_blocks):
        if [mm["name"] for mm in nb["members"]] != [members[i]["name"] for i in idxs]:
            refuse("self-check: the members of block %r changed" % lab)
        if nb["prefix"] != blk["prefix"] or nb["closing"] != blk["closing"]:
            refuse("self-check: the head or the closing of block %r is not verbatim" % lab)
        if nb["layout"]:
            refuse("self-check: block %r layout: %s" % (lab, "; ".join(nb["layout"])))
    # the other items of the file are untouched
    before = [text[it["start"]:it["end"]] for i, it in enumerate(parse_items(text)[0]) if i != lb["index"]]
    after = [new_text[it["start"]:it["end"]] for i, it in enumerate(items2) if not (start_idx <= i < start_idx + k)]
    if before != after:
        refuse("self-check: an item other than the impl changed")
    # the method multiset (the check of verify-methods) and the lossless inverse
    mb = block_records(text, blk)
    ma = [r for nb in new_blocks for r in block_records(new_text, nb)]
    diff = compare_records(mb, ma, ignore_order=regroup, allow_vis=False, loose=False)
    if diff["differing"]:
        refuse("self-check: verify-methods differs: %s" % "; ".join(diff["lines"][:3]))
    order = inf["order"] if regroup else None
    back, _ = merge_text(new_text, sel, nth=cands2.index(run[0]) + 1, count=k, order=order, tidy=tidy)
    if back != text:
        refuse("self-check: split then merge does not give the original bytes back")


def merge_text(text, sel, nth=None, count=None, order=None, tidy=False):
    """-> (new_text, info): the run of adjacent blocks of one head joined into one block."""
    sel, nth = split_sel(sel, nth)
    items, m, info, cands = select_impl_blocks(text, sel)
    blocks = [analyse_impl(text, m, info, c) for c in cands]
    if nth is None:
        # exactly one run, else refuse
        runs = _runs(text, blocks, tidy)
        if len(runs) != 1:
            refuse("%d runs of adjacent blocks match %r (starting at blocks %s): say --nth K" %
                   (len(runs), sel, ", ".join(str(r[0] + 1) for r in runs)))
        i0 = runs[0][0]
    else:
        if nth < 1 or nth > len(blocks):
            refuse("--nth %d: only %d blocks match %r" % (nth, len(blocks), sel))
        i0 = nth - 1
    run = [i0]
    while run[-1] + 1 < len(blocks) and (count is None or len(run) < count):
        if not _adjacent(text, blocks[run[-1]], blocks[run[-1] + 1], tidy):
            break
        run.append(run[-1] + 1)
    if count is not None and len(run) != count:
        refuse("--count %d: only %d adjacent identical blocks start at block %d" % (count, len(run), i0 + 1))
    if len(run) < 2:
        refuse("nothing to merge: block %d has no adjacent block of the same head" % (i0 + 1))
    rb = [blocks[i] for i in run]
    for b in rb:
        if b["trait"]:
            refuse("a trait impl: not touched")
        if b["layout"]:
            refuse("line %d: %s" % (b["first"], "; ".join(b["layout"])))
    units = []
    for j, b in enumerate(rb):
        for q, mm in enumerate(b["members"]):
            t = text[mm["ustart"]:mm["uend"]]
            if tidy and j > 0 and q == 0:
                gap = text[rb[j - 1]["end"]:b["start"]]
                t = b["eol"] * (len(gap) // len(b["eol"]) - 1) + t  # the blank lines split-impl --tidy moved into the gap
            units.append((mm["name"], t))
    if order is not None:
        names = [u[0] for u in units]
        if len(set(names)) != len(names):
            refuse("--order: duplicate member names in the blocks")
        if sorted(order) != sorted(names) or len(set(order)) != len(order):
            miss = sorted(set(names) - set(order))
            extra = sorted(set(order) - set(names))
            refuse("--order does not match the members of the blocks (missing %s; unknown %s)" % (miss[:6], extra[:6]))
        by = dict(units)
        units = [(n, by[n]) for n in order]
    joined = rb[0]["head_text"] + "".join(u[1] for u in units) + rb[0]["closing"]
    new_text = text[:rb[0]["start"]] + joined + text[rb[-1]["end"]:]
    return new_text, {"blocks": len(run), "members": len(units), "first_block": i0 + 1, "reordered": order is not None}


def _adjacent(text, a, b, tidy=False):
    if b["index"] != a["index"] + 1 or a["eol"] == "":
        return False
    gap = text[a["end"]:b["start"]]
    n_eol = len(gap) // len(a["eol"])
    gap_ok = (n_eol >= 1 and gap == a["eol"] * n_eol) if tidy else gap == a["eol"] * 2
    return gap_ok and a["prefix"] == b["prefix"] and a["closing"] == b["closing"] and a["eol"] == b["eol"]


def _runs(text, blocks, tidy=False):
    runs = []
    for i, b in enumerate(blocks):
        if i > 0 and _adjacent(text, blocks[i - 1], b, tidy):
            runs[-1].append(i)
        else:
            runs.append([i])
    return runs


# ---------------------------------------------------------------------------------------------- verify-methods
def norm_member(raw, loose=False, drop_vis=False):
    """The comparison text of one member unit: whitespace outside string literals collapsed per line (a line
    break stays: a `//` comment ends there), empty lines dropped; `loose`: rustfmt-proof as in `verify --loose`."""
    if drop_vis:
        mk = mask(raw)
        p = skip_attrs(mk, 0)
        mt = VIS_WORD.match(mk, p)
        if mt:
            raw = raw[:p] + raw[mt.end():]
    if loose:
        return loosen(raw)
    # CRLF is LF for rustc (also inside a literal); every other character of a string / char literal is kept
    # EXACTLY (QA F1: the per-line strip and the empty-line drop used to eat the indentation, the trailing blanks
    # and the blank lines inside a multi-line literal, which are part of its value)
    raw = raw.replace("\r\n", "\n")
    info = {}
    mk = mask(raw, info)
    inlit = bytearray(len(raw))
    for a, b in info["lit"]:
        inlit[a:b] = b"\x01" * (b - a)
    out = []
    pending = ""  # "" | " " | "\n": the whitespace run outside literals that waits for the next character
    for ch, mc, il in zip(raw, mk, inlit):
        if not il and ch.isspace() and mc.isspace():
            pending = "\n" if (ch == "\n" or pending == "\n") else " "
            continue
        if pending and out:
            out.append(pending)
        pending = ""
        out.append(ch)
    return "".join(out)


def prefix_attrs(prefix):
    """The attributes above an `impl` head (`#[cfg(test)]`, `#[allow(..)]`), whitespace-normalised, as one string
    (QA F5: they decide whether the whole block is compiled; verify-methods used to be blind to them)."""
    mk = mask(prefix)
    n = len(mk)
    pos = 0
    spans = []
    while True:
        while pos < n and mk[pos].isspace():
            pos += 1
        if mk.startswith("#", pos) and pos + 1 < n and (mk[pos + 1] == "[" or mk[pos + 1:pos + 3] == "!["):
            a = pos
            pos = mk.index("[", pos)
            depth = 0
            while pos < n:
                if mk[pos] == "[":
                    depth += 1
                elif mk[pos] == "]":
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            spans.append((a, pos))
            continue
        break
    return " ".join(norm_member(prefix[a:b]) for a, b in spans)


def block_records(text, blk, file="", seq0=0):
    recs = []
    attrs = prefix_attrs(blk["prefix"])
    head = (attrs + " " + blk["head"]) if attrs else blk["head"]
    for i, mm in enumerate(blk["members"]):
        raw = text[mm["ustart"]:mm["uend"]]
        recs.append({"head": head, "name": mm["name"], "kind": mm["kind"], "raw": raw, "file": file,
                     "line": mm["line"], "pos": seq0 + i, "block": blk["start"]})
    return recs


def member_records(text, impl_filter=None, file="", skipped=None):
    items, m, info, lights = light_impls(text)
    recs = []
    for lb in lights:
        if impl_filter is not None and not sel_matches(lb, impl_filter):
            continue
        try:
            blk = analyse_impl(text, m, info, lb)
        except Refusal as ex:
            if skipped is None:
                refuse("%s: impl at line %d: %s" % (file or "<text>", lb["item"]["first"], ex))
            skipped.append("%s:%d %s" % (file, lb["item"]["first"], ex))
            continue
        recs.extend(block_records(text, blk, file))
    return recs


def tree_member_records(path, impl_filter=None, skipped=None):
    recs = []
    if not os.path.exists(path):
        refuse("no such file or directory: %s" % path)
    if os.path.isfile(path):
        recs.extend(member_records(read(path), impl_filter, os.path.basename(path), skipped))
    else:
        for dp, dn, fn in os.walk(path):
            dn[:] = sorted(d for d in dn if d not in ("target", ".git"))
            for f in sorted(fn):
                if f.endswith(".rs"):
                    full = os.path.join(dp, f)
                    rel = os.path.relpath(full, path).replace("\\", "/")
                    try:
                        recs.extend(member_records(read(full), impl_filter, rel, skipped))
                    except Refusal as ex:
                        if skipped is None:
                            raise
                        skipped.append("%s %s" % (rel, ex))
    for i, r in enumerate(recs):
        r["pos"] = i
    return recs


def first_diff(a, b):
    la, lb = a.split("\n"), b.split("\n")
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else "<missing>"
        y = lb[i] if i < len(lb) else "<missing>"
        if x != y:
            return "line %d: %r -> %r" % (i + 1, x[:90], y[:90])
    return ""


def compare_records(before, after, ignore_order, allow_vis, loose):
    """The multiset of (head, name, normalised text) of two states, and the order. -> dict(lines, differing, ...)"""
    def key(r, vis_drop=False):
        return (r["head"], r["name"], norm_member(r["raw"], loose, drop_vis=vis_drop))

    cb, ca = {}, {}
    for r in before:
        cb.setdefault(key(r), []).append(r)
    for r in after:
        ca.setdefault(key(r), []).append(r)
    removed, added = [], []
    for k in sorted(set(cb) | set(ca)):
        nb, na = len(cb.get(k, [])), len(ca.get(k, []))
        if nb > na:
            removed.extend(cb[k][na:])
        elif na > nb:
            added.extend(ca[k][nb:])
    lines = []
    differing = 0
    vis_changes = []
    changed = []
    # pair removed with added of the same (head, name)
    rem_by = {}
    for r in removed:
        rem_by.setdefault((r["head"], r["name"]), []).append(r)
    unpaired_added = []
    for a in added:
        lst = rem_by.get((a["head"], a["name"]))
        if lst:
            r = lst.pop(0)
            if key(r, True) == key(a, True):
                vis_changes.append((r, a))
            else:
                changed.append((r, a))
        else:
            unpaired_added.append(a)
    unpaired_removed = [r for lst in rem_by.values() for r in lst]
    for r, a in changed:
        differing += 1
        lines.append("CHANGED %s::%s (%s:%d -> %s:%d): %s" % (
            r["head"], r["name"], r["file"], r["line"], a["file"], a["line"],
            first_diff(key(r)[2], key(a)[2])))
    for r in sorted(unpaired_removed, key=lambda x: x["pos"]):
        differing += 1
        lines.append("REMOVED %s::%s (%s:%d)" % (r["head"], r["name"], r["file"], r["line"]))
    for a in sorted(unpaired_added, key=lambda x: x["pos"]):
        differing += 1
        lines.append("ADDED %s::%s (%s:%d)" % (a["head"], a["name"], a["file"], a["line"]))
    for r, a in vis_changes:
        if not allow_vis:
            differing += 1
        lines.append("VISIBILITY %s::%s: %r -> %r%s" % (
            r["head"], r["name"], _vis_of(r["raw"]) or "(none)", _vis_of(a["raw"]) or "(none)",
            "" if allow_vis else " [not allowed: pass --allow-visibility]"))
    order_same = True
    if not ignore_order:
        sb = [(r["head"], r["name"]) for r in before]
        sa = [(r["head"], r["name"]) for r in after]
        if sorted(sb) == sorted(sa) and sb != sa:
            order_same = False
            differing += 1
            i = next(i for i in range(len(sb)) if sb[i] != sa[i])
            lines.append("ORDER differs from position %d: %s::%s -> %s::%s" % (i + 1, sb[i][0], sb[i][1], sa[i][0], sa[i][1]))
    return {"lines": lines, "differing": differing, "order_same": order_same, "vis": len(vis_changes),
            "changed": len(changed), "removed": len(unpaired_removed), "added": len(unpaired_added)}


def _vis_of(raw):
    mk = mask(raw)
    p = skip_attrs(mk, 0)
    mt = VIS_WORD.match(mk, p)
    return norm_ws(raw[p:mt.end()]) if mt else ""


# ---------------------------------------------------------------------------------------------- impl commands
def atomic_write(path, text, expect=None):
    """Write `text` to `path` by a temp file in the same directory and `os.replace`; the temp file is removed on
    any failure, the original stays intact. DECIDED (QA F6):
      * a symlink is followed: the TARGET is replaced and the link stays a link (os.replace on the link itself
        used to turn it into a regular file and leave the target untouched);
      * the permission bits of the file are kept (a new file gets 0666 & ~umask, not mkstemp's 0600); owner, ACLs
        and hard links are not (the file gets a new inode);
      * `expect` (the text the caller read): when the file no longer holds exactly that, nothing is written
        (`the file changed while the tool ran`): the race between the read and the write is narrowed to the gap
        between this check and os.replace, it is not closed;
      * the directory is fsynced after the replace (best effort), so a crash cannot lose the rename."""
    path = os.path.realpath(path)
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".move-region-", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            shutil.copymode(path, tmp)
        except OSError:
            um = os.umask(0)
            os.umask(um)
            try:
                os.chmod(tmp, 0o666 & ~um)
            except OSError:
                pass
        if expect is not None:
            try:
                with open(path, "r", encoding="utf-8", newline="") as fh:
                    now = fh.read()
            except (OSError, UnicodeDecodeError):
                now = None
            if now != expect:
                raise OSError("the file changed while the tool ran: %s" % path)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def impl_sel(a, spec_impl=None):
    sel = a.impl or spec_impl
    if not sel:
        refuse("--impl is required (the impl head text, e.g. \"impl AgentHub\", or impl:AgentHub)")
    return sel


def flat_group_map(groups):
    """name -> group for a spec without ranges (None when a range is present)."""
    gmap = {}
    for g, toks in groups:
        for t in toks:
            if ".." in t:
                return None
            if t in gmap and gmap[t] != g:
                refuse("the spec lists %r in %r and in %r" % (t, gmap[t], g))
            gmap[t] = g
    return gmap


def cmd_methods(a):
    text = read(os.path.join(a.src_dir, a.src))
    spec_impl, rest, groups = (parse_spec(read(a.spec)) if a.spec else (None, None, []))
    sel = impl_sel(a, spec_impl)
    sel, nth = split_sel(sel, None)
    items, m, info, lights = light_impls(text)
    cands = [lb for lb in lights if sel_matches(lb, sel)]
    if not cands:
        refuse("no top-level impl block matches %r" % sel)
    nth = a.nth if getattr(a, "nth", None) else nth  # (QA: the `#n` of the selector was parsed and ignored)
    if nth is not None:
        if nth < 1 or nth > len(cands):
            refuse("--nth %d: only %d blocks match %r" % (nth, len(cands), sel))
        picked_one = cands[nth - 1]
    else:
        picked_one = None
    gmap = flat_group_map(groups) if groups else None
    if a.blocks_of and gmap is None:
        refuse("--blocks-of needs --spec with explicit method names (no a..b ranges): the blocks may no longer hold both ends")
    picked = []
    for ci, lb in enumerate(cands, 1):
        if picked_one is not None and lb is not picked_one:
            continue
        blk = analyse_impl(text, m, info, lb)
        names = [mm["name"] for mm in blk["members"]]
        if gmap is not None:
            labels = [gmap.get(n, rest or "?") for n in names]
        elif groups and len(cands) == 1:
            labels = resolve_labels(blk["members"], groups, rest, None, False)
        else:
            labels = None
        if a.blocks_of:
            gs = set(labels)
            if gs == {a.blocks_of}:
                same = [x for x in lights if x["name"] == lb["name"]]
                picked.append("impl:%s#%d" % (lb["name"], same.index(lb) + 1))
            elif a.blocks_of in gs:
                refuse("block %d mixes groups %s" % (ci, sorted(gs)))
            continue
        print("block %d: lines %d-%d, %d members, head %r%s%s" % (
            ci, line_of(text, blk["start"]), line_of(text, blk["cl"]), len(blk["members"]), blk["head"],
            " [trait impl]" if blk["trait"] else "", (" [%s]" % ",".join(sorted(set(labels)))) if labels else ""))
        if a.brief:
            continue
        for i, mm in enumerate(blk["members"], 1):
            print("%3d %d-%d %s %s%s" % (i, line_of(text, mm["ustart"]), line_of(text, max(mm["ustart"], mm["uend"] - 1)),
                                         mm["kind"], mm["name"], ("  [%s]" % labels[i - 1]) if labels else ""))
    if a.blocks_of:
        if not picked:
            refuse("no block of the group %r (it may already be moved)" % a.blocks_of)
        print(",".join(picked))


def cmd_split_impl(a):
    path = os.path.join(a.src_dir, a.src)
    text = read(path)
    spec_impl, rest, groups = (parse_spec(read(a.spec)) if a.spec else (None, None, []))
    for g in a.group or []:
        if "=" not in g:
            refuse("--group NAME=m1,m2,a..b expected: %r" % g)
        n, v = g.split("=", 1)
        groups.append((n.strip(), [t for t in re.split(r"[\s,]+", v) if t]))
    if a.rest_group:
        rest = a.rest_group
    sel = impl_sel(a, spec_impl)
    if a.regroup and not a.order_out:
        refuse("--regroup needs --order-out FILE (the original method order, for merge-impl --order)")
    merged = {}
    for g, toks in groups:
        merged.setdefault(g, []).extend(toks)
    groups = list(merged.items())
    new_text, inf = split_impl_text(text, sel, groups=groups, rest=rest, ats=a.at, every=a.every,
                                    regroup=a.regroup, nth=a.nth, tidy=a.tidy)
    print("split-impl: %s: %s -> %d blocks, %d members, %d groups, %d -> %d lines" % (
        a.src, sel, len(inf["blocks"]), inf["members"], inf["groups"], inf["lines_before"], inf["lines_after"]))
    for i, b in enumerate(inf["blocks"], 1):
        print("  block %d %-14s %3d methods %5d lines  %s%s" % (
            i, b["label"], len(b["methods"]), b["lines"], ", ".join(b["methods"][:4]),
            " ..." if len(b["methods"]) > 4 else ""))
    summary = ("SUMMARY split-impl status=ok file=%s impl=%r mode=%s blocks=%d members=%d groups=%d first_block=%d "
               "lines_before=%d lines_after=%d tidy=%s verify=ok roundtrip=ok%s" % (
                   a.src, sel, "regroup" if a.regroup else "runs", len(inf["blocks"]), inf["members"], inf["groups"],
                   inf["first_block"], inf["lines_before"], inf["lines_after"], str(a.tidy).lower(),
                   " dry-run" if a.dry_run else ""))
    if not a.dry_run:
        # the order file FIRST (QA F6): when it cannot be written nothing has changed; when the source cannot be
        # written afterwards the new order file is removed again (it is only useful beside the split source)
        order_new = bool(a.order_out) and not os.path.lexists(a.order_out)
        try:
            if a.order_out:
                atomic_write(a.order_out, "\n".join(inf["order"]) + "\n")
        except OSError as ex:
            refuse("write failed: %s (nothing was written)" % ex)
        try:
            atomic_write(path, new_text, expect=text)
        except OSError as ex:
            if order_new:
                try:
                    os.unlink(a.order_out)
                except OSError:
                    pass
            refuse("write failed: %s (the source file is unchanged)" % ex)
    print(summary)


def read_order(a):
    if a.order_names:
        return [t for t in re.split(r"[\s,]+", a.order_names) if t]
    if a.order:
        return [t for t in re.split(r"\s+", read(a.order)) if t]
    return None


def cmd_merge_impl(a):
    path = os.path.join(a.src_dir, a.src)
    text = read(path)
    sel = impl_sel(a)
    new_text, inf = merge_text(text, sel, nth=a.nth, count=a.count, order=read_order(a), tidy=a.tidy)
    print("merge-impl: %s: %s -> %d blocks joined into one, %d members, order %s" % (
        a.src, sel, inf["blocks"], inf["members"], "restored from the list" if inf["reordered"] else "as found"))
    if not a.dry_run:
        try:
            atomic_write(path, new_text, expect=text)
        except OSError as ex:
            refuse("write failed: %s (the source file is unchanged)" % ex)
    print("SUMMARY merge-impl status=ok file=%s impl=%r blocks=%d members=%d first_block=%d reordered=%s%s" % (
        a.src, sel, inf["blocks"], inf["members"], inf["first_block"], str(inf["reordered"]).lower(),
        " dry-run" if a.dry_run else ""))


def set_vis_text(text, sel, names, vis, replace=False, skip_missing=False):
    """-> (new_text, info): the visibility word `vis` in front of the named members of every block of the head
    (the compiler-driven `pub(super)` words of a slice, kept apart from the moves). A member that already has
    that word is left alone; another word is refused unless `replace`."""
    sel, _ = split_sel(sel, None)
    if not re.match(r"^pub(?:\s*\([^)]*\))?$", vis):
        refuse("--vis must be a visibility word (pub, pub(crate), pub(super), pub(in path)): %r" % vis)
    items, m, info, cands = select_impl_blocks(text, sel)
    found = {}
    for lb in cands:
        blk = analyse_impl(text, m, info, lb)
        if blk["trait"]:
            continue  # members of a trait impl carry no visibility
        if blk["layout"]:
            refuse("line %d: %s" % (blk["first"], "; ".join(blk["layout"])))
        for mm in blk["members"]:
            if mm["name"] in names:
                found.setdefault(mm["name"], []).append(mm)
    missing = [n for n in names if n not in found]
    if missing and not skip_missing:
        refuse("members not found in the blocks of %r: %s" % (sel, ", ".join(missing)))
    twice = sorted(n for n, v in found.items() if len(v) > 1)
    if twice:
        refuse("member names that occur more than once (cfg twins?): %s" % ", ".join(twice))
    edits = []
    for name, (mm,) in sorted(found.items(), key=lambda kv: kv[1][0]["cstart"]):
        hp = skip_attrs(m, mm["cstart"])
        mt = VIS_WORD.match(m, hp)
        if mt:
            cur = norm_ws(text[hp:mt.end()])
            if cur == vis:
                continue
            if not replace:
                refuse("member %s already has %r (pass --replace to change it)" % (name, cur))
            edits.append((hp, mt.end(), vis + " "))
        else:
            edits.append((hp, hp, vis + " "))
    new_text = text
    for a_, b_, ins in sorted(edits, reverse=True):
        new_text = new_text[:a_] + ins + new_text[b_:]
    before = []
    after = []
    for src, out in ((text, before), (new_text, after)):
        i2, m2, inf2, c2 = select_impl_blocks(src, sel)
        for lb in c2:
            out.extend(block_records(src, analyse_impl(src, m2, inf2, lb)))
    res = compare_records(before, after, False, True, False)
    if res["differing"] or res["vis"] != len(edits):
        refuse("self-check: verify-methods --allow-visibility: %d differing, %d visibility changes for %d edits" %
               (res["differing"], res["vis"], len(edits)))
    return new_text, {"edited": sorted(found), "changed": len(edits), "missing": missing}


def cmd_set_vis(a):
    path = os.path.join(a.src_dir, a.src)
    text = read(path)
    names = [t for t in re.split(r"[\s,]+", a.names) if t]
    if not names:
        refuse("--names is empty")
    new_text, inf = set_vis_text(text, impl_sel(a), names, a.vis, a.replace, a.skip_missing)
    print("set-vis: %s: %s: %d of %d members got %s%s" % (a.src, a.impl, inf["changed"], len(names), a.vis,
                                                          ("; not in this file: " + ", ".join(inf["missing"])) if inf["missing"] else ""))
    if not a.dry_run and new_text != text:
        try:
            atomic_write(path, new_text, expect=text)
        except OSError as ex:
            refuse("write failed: %s (the source file is unchanged)" % ex)
    print("SUMMARY set-vis status=ok file=%s impl=%r vis=%r requested=%d changed=%d missing=%d%s" % (
        a.src, a.impl, a.vis, len(names), inf["changed"], len(inf["missing"]), " dry-run" if a.dry_run else ""))


def cmd_verify_methods(a):
    skipped = [] if a.skip_unreadable else None
    b = tree_member_records(a.before, a.impl, skipped)
    c = tree_member_records(a.after, a.impl, skipped)
    # QA F9: two empty sides are "0 differing" for any typo of --impl: a comparison of nothing is a refusal
    if not b:
        refuse("the BEFORE state has no impl member%s: nothing to compare (a typo in --impl, or a file the lexer "
               "reads as no impl)" % ((" for --impl %r" % a.impl) if a.impl else ""))
    if a.expect_methods is not None and (len(b) != a.expect_methods or len(c) != a.expect_methods):
        refuse("--expect-methods %d: the before state has %d members, the after state %d" % (a.expect_methods, len(b), len(c)))
    res = compare_records(b, c, a.ignore_order, a.allow_visibility, a.loose)
    for ln in res["lines"]:
        print(ln)
    for s in skipped or []:
        print("SKIPPED (unreadable impl, not compared): " + s)
    nb = len({(r["file"], r["block"]) for r in b})
    na = len({(r["file"], r["block"]) for r in c})
    order = "ignored" if a.ignore_order else ("same" if res["order_same"] else "differs")
    print("verify-methods: before %d blocks %d methods, after %d blocks %d methods, %d differing (changed %d, removed %d, "
          "added %d, visibility-only %d%s), order %s" % (
              nb, len(b), na, len(c), res["differing"], res["changed"], res["removed"], res["added"], res["vis"],
              " allowed" if a.allow_visibility else "", order))
    print("SUMMARY verify-methods status=%s before_blocks=%d before_methods=%d after_blocks=%d after_methods=%d "
          "differing=%d changed=%d removed=%d added=%d visibility=%d order=%s skipped=%d" % (
              "ok" if not res["differing"] else "differ", nb, len(b), na, len(c), res["differing"], res["changed"],
              res["removed"], res["added"], res["vis"], order, len(skipped or [])))
    sys.exit(1 if res["differing"] else 0)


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
    p = sub.add_parser("methods", help="list the members of an impl block (and their group under --spec)")
    p.add_argument("--src", default="main.rs")
    p.add_argument("--impl", help='the impl head text ("impl AgentHub"), or impl:Type; a trailing #n picks the nth matching block')
    p.add_argument("--spec")
    p.add_argument("--nth", type=int, help="only the nth matching block (the same as a trailing #n in --impl)")
    p.add_argument("--blocks-of", help="print the mover selectors (impl:Type#k,..) of the blocks that hold only the members of this "
                                       "spec group (the spec must name its methods, no ranges)")
    p.add_argument("--brief", action="store_true", help="one line per block")
    p.set_defaults(fn=cmd_methods)
    p = sub.add_parser("split-impl", help="cut one impl block into several blocks of the same head, in place")
    p.add_argument("--src", default="main.rs")
    p.add_argument("--impl", help='the impl head text ("impl AgentHub"), or impl:Type; a trailing #n picks the nth matching block')
    p.add_argument("--nth", type=int, help="the nth matching block (1-based); needed when several blocks match")
    p.add_argument("--spec", help="spec file: `impl: HEAD`, `rest-group: NAME`, `group: method a..b ...`")
    p.add_argument("--group", action="append", help="NAME=m1,m2,a..b (repeatable; the same NAME merges)")
    p.add_argument("--rest-group", help="the group of every member no group names")
    p.add_argument("--at", action="append", help="cut before this member (repeatable)")
    p.add_argument("--every", action="store_true", help="one block per member")
    p.add_argument("--regroup", action="store_true", help="one block per group (members move: needs --order-out)")
    p.add_argument("--order-out", help="with --regroup: write the original member order here (merge-impl --order)")
    p.add_argument("--tidy", action="store_true", help="rustfmt-clean blocks: the blank lines that open a unit become the gap "
                   "between the blocks (rustfmt drops a blank line after `{`); the inverse is merge-impl --tidy")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_split_impl)
    p = sub.add_parser("merge-impl", help="the inverse of split-impl: join adjacent blocks of one head")
    p.add_argument("--src", default="main.rs")
    p.add_argument("--impl")
    p.add_argument("--nth", type=int, help="the first block of the run to join (1-based among the matching blocks)")
    p.add_argument("--count", type=int, help="join exactly this many adjacent blocks")
    p.add_argument("--order", help="file with the member names in the original order")
    p.add_argument("--order-names", help="the same, comma separated")
    p.add_argument("--tidy", action="store_true", help="the inverse of split-impl --tidy (also right for a file rustfmt has formatted)")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_merge_impl)
    p = sub.add_parser("set-vis", help="put a visibility word in front of named members (the compiler-driven words of a slice)")
    p.add_argument("--src", default="main.rs")
    p.add_argument("--impl", help="the impl head text, applied to every block of that head in the file")
    p.add_argument("--names", required=True, help="member names, comma or blank separated")
    p.add_argument("--vis", default="pub(super)")
    p.add_argument("--replace", action="store_true", help="change a different visibility word the member already has")
    p.add_argument("--skip-missing", action="store_true", help="names not in this file are listed, not refused")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_set_vis)
    p = sub.add_parser("verify-methods", help="the multiset of (impl head, member name, normalised text) of two states")
    p.add_argument("--before", required=True, help="a file or a source tree")
    p.add_argument("--after", required=True)
    p.add_argument("--impl", help="only the blocks of this head")
    p.add_argument("--allow-visibility", action="store_true", help="a member whose only difference is its visibility word is listed, not counted")
    p.add_argument("--ignore-order", action="store_true", help="do not compare the member order (blocks moved between files)")
    p.add_argument("--loose", action="store_true", help="ignore whitespace outside literals and trailing commas (after rustfmt)")
    p.add_argument("--skip-unreadable", action="store_true", help="list and skip impl blocks the member scanner refuses (whole-tree runs)")
    p.add_argument("--expect-methods", type=int, help="refuse (exit 2) unless BOTH states hold exactly this many members (the count in the runbook)")
    p.set_defaults(fn=cmd_verify_methods)
    a = ap.parse_args()
    try:
        a.fn(a)
    except Refusal as ex:
        sys.stderr.write("move-region: REFUSED: %s\nmove-region: nothing was written\n" % ex)
        sys.exit(2)
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception:
        # QA F7: a bug of the tool must not look like `verify-methods found a difference` (exit 1)
        import traceback
        traceback.print_exc()
        sys.stderr.write("move-region: INTERNAL ERROR (a bug in the tool; exit 3)\n")
        sys.exit(3)


if __name__ == "__main__":
    main()
