#!/usr/bin/env python3
"""Third-party licence report, policy check and NOTICE skeleton (public export, licence tooling).

Reads the JSON of `cargo metadata --format-version 1` and the policy
ci/public-export/licence-policy.toml, and prints, per third-party crate, the licence expression and a
verdict. Normally run through scripts/public-export/licences.sh (which obtains the metadata); it can
be run on a saved file:

    licence_report.py --metadata metadata.json --policy licence-policy.toml
        [--all] [--tsv FILE] [--notice FILE] [--strict] [--name NAME]

Verdicts: ALLOW, OBLIGATION (allowed, the licence carries a duty listed in the policy),
EXCEPTION (allowed only by an entry of [[exceptions]]), DENY, UNKNOWN (no licence field, or an
expression that cannot be evaluated). Crates are classed normal (linked into the shipped binary
through normal dependencies), build (build scripts and proc-macros only) or dev (tests only).
Exit status: 0 = no DENY/UNKNOWN among normal and build crates, 1 = at least one (dev-only
crates fail only with --strict), 2 = usage or input error. Needs Python >= 3.11 (tomllib); stdlib only.
"""
import argparse
import fnmatch
import json
import re
import sys
import tomllib

TOKEN = re.compile(r"\s*(\(|\)|/|[^\s()/]+)")


class SpdxError(ValueError):
    pass


def tokenize(expr):
    out, pos = [], 0
    expr = expr.strip()
    while pos < len(expr):
        m = TOKEN.match(expr, pos)
        if not m:
            raise SpdxError("cannot tokenize " + repr(expr))
        out.append(m.group(1))
        pos = m.end()
    return out


def parse(expr):
    """Tree: ('id', text) | ('and', [..]) | ('or', [..]). `/` is the legacy cargo spelling of OR."""
    toks = tokenize(expr)
    if not toks:
        raise SpdxError("empty expression")
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def p_or():
        parts = [p_and()]
        while peek() is not None and (peek().upper() == "OR" or peek() == "/"):
            take()
            parts.append(p_and())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def p_and():
        parts = [p_atom()]
        while peek() is not None and peek().upper() == "AND":
            take()
            parts.append(p_atom())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def p_atom():
        t = peek()
        if t is None:
            raise SpdxError("unexpected end of " + repr(expr))
        if t == "(":
            take()
            node = p_or()
            if peek() != ")":
                raise SpdxError("unbalanced parenthesis in " + repr(expr))
            take()
            return node
        if t in (")", "/") or t.upper() in ("AND", "OR", "WITH"):
            raise SpdxError("unexpected " + repr(t) + " in " + repr(expr))
        take()
        ident = t
        if peek() is not None and peek().upper() == "WITH":
            take()
            if peek() is None:
                raise SpdxError("WITH without an exception in " + repr(expr))
            ident += " WITH " + take()
        return ("id", ident)

    tree = p_or()
    if pos != len(toks):
        raise SpdxError("trailing text in " + repr(expr))
    return tree


class Policy:
    def __init__(self, data):
        pol = data.get("policy", {})
        self.allow = [a.lower() for a in pol.get("allow", [])]
        self.deny = [d.lower() for d in pol.get("deny", [])]
        self.unknown = pol.get("unknown", "deny")
        self.obligations = {k.lower(): v for k, v in data.get("obligations", {}).items()}
        self.exceptions = data.get("exceptions", [])
        if self.unknown != "deny":
            raise ValueError('[policy] unknown must be "deny"')
        for e in self.exceptions:
            if "crate" not in e or "reason" not in e:
                raise ValueError("every [[exceptions]] entry needs `crate` and `reason`")

    def exception_for(self, name, version):
        for e in self.exceptions:
            if e["crate"] == name and e.get("version", version) == version:
                return e
        return None

    def denied(self, ident):
        base = ident.lower()
        return any(fnmatch.fnmatchcase(base, d) or fnmatch.fnmatchcase(base.split(" with ")[0], d) for d in self.deny)

    def allowed(self, ident, extra):
        low = ident.lower()
        base = low.split(" with ")[0]
        pool = self.allow + [x.lower() for x in extra]
        return low in pool or base in pool


def evaluate(node, policy, extra):
    """Return (ok, chosen ids, used_extra). OR prefers the branch with the fewest obligations."""
    kind = node[0]
    if kind == "id":
        ident = node[1]
        if policy.denied(ident):
            return False, [], False
        if policy.allowed(ident, extra):
            low = ident.lower()
            used = low not in policy.allow and low.split(" with ")[0] not in policy.allow
            return True, [ident], used
        return False, [], False
    results = [evaluate(c, policy, extra) for c in node[1]]
    if kind == "and":
        if all(r[0] for r in results):
            return True, [i for r in results for i in r[1]], any(r[2] for r in results)
        return False, [], False
    good = [r for r in results if r[0]]
    if not good:
        return False, [], False

    def cost(r):
        duties = sum(1 for i in r[1] if i.lower().split(" with ")[0] in policy.obligations)
        # ties: the licence listed first in the policy's allow list wins (MIT before Zlib, ...)
        rank = sum(policy.allow.index(i.lower().split(" with ")[0]) if i.lower().split(" with ")[0] in policy.allow else 99
                   for i in r[1])
        return (r[2], duties, rank, len(r[1]))

    best = min(good, key=cost)
    return True, best[1], best[2]


def reach(start, nodes, kinds):
    seen, stack = set(start), list(start)
    while stack:
        cur = stack.pop()
        for d in nodes.get(cur, {}).get("deps", []):
            if any(k.get("kind") in kinds for k in d.get("dep_kinds", [])) and d["pkg"] not in seen:
                seen.add(d["pkg"])
                stack.append(d["pkg"])
    return seen


def classify(meta):
    members = set(meta.get("workspace_members", []))
    nodes = {n["id"]: n for n in meta.get("resolve", {}).get("nodes", [])}
    normal = reach(members, nodes, {None})
    built = reach(members, nodes, {None, "build"})
    return members, normal, built


def build_rows(meta, policy):
    members, normal, built = classify(meta)
    rows, used_exc = [], set()
    for pkg in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
        if pkg["id"] in members:
            continue
        cls = "normal" if pkg["id"] in normal else "build" if pkg["id"] in built else "dev"
        expr = pkg.get("license")
        exc = policy.exception_for(pkg["name"], pkg["version"])
        note, extra, clarified = "", [], False
        if exc is not None:
            used_exc.add(id(exc))
            extra = exc.get("allow", [])
            if "clarify" in exc and not expr:
                expr, clarified = exc["clarify"], True
        if not expr:
            lf = pkg.get("license_file")
            row = dict(name=pkg["name"], version=pkg["version"], cls=cls, expr="(none)", chosen=[],
                       verdict="UNKNOWN", note="no license field" + (" (license_file: %s)" % lf if lf else ""),
                       repo=pkg.get("repository") or "")
            rows.append(row)
            continue
        try:
            ok, chosen, used = evaluate(parse(expr), policy, extra)
            chosen = list(dict.fromkeys(chosen))
        except SpdxError as err:
            rows.append(dict(name=pkg["name"], version=pkg["version"], cls=cls, expr=expr, chosen=[],
                             verdict="UNKNOWN", note="unparseable: %s" % err, repo=pkg.get("repository") or ""))
            continue
        if not ok:
            denied = parse_denied(expr, policy)
            rows.append(dict(name=pkg["name"], version=pkg["version"], cls=cls, expr=expr, chosen=[],
                             verdict="DENY" if denied else "UNKNOWN",
                             note=("denied licence: " + denied) if denied else "licence not in the allow list",
                             repo=pkg.get("repository") or ""))
            continue
        duties = [policy.obligations[i.lower().split(" with ")[0]] for i in chosen if i.lower().split(" with ")[0] in policy.obligations]
        verdict = "ALLOW"
        if duties:
            verdict, note = "OBLIGATION", "; ".join(sorted(set(duties)))
        if exc is not None:
            verdict = "EXCEPTION"
            note = (note + "; " if note else "") + "exception: " + exc["reason"]
            if exc.get("obligation"):
                note += "; duty: " + exc["obligation"]
        alt = parse_denied(expr, policy)
        if verdict == "ALLOW" and alt:
            note = "choose %s (the %s alternative is not taken)" % (" AND ".join(chosen), alt)
        rows.append(dict(name=pkg["name"], version=pkg["version"], cls=cls, expr=expr, chosen=chosen,
                         verdict=verdict, note=note, repo=pkg.get("repository") or "",
                         exc=exc if exc is not None else None))
    stale = [e for e in policy.exceptions if id(e) not in used_exc]
    return rows, stale


def parse_denied(expr, policy):
    for ident in re.findall(r"[A-Za-z0-9.+-]+", expr):
        if ident.upper() not in ("AND", "OR", "WITH") and policy.denied(ident):
            return ident
    return ""


def fmt_table(rows, header):
    widths = [max(len(str(r[i])) for r in [header] + rows) for i in range(len(header))]
    out = []
    for r in [header] + rows:
        out.append("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)).rstrip())
    return "\n".join(out)


# The one item this tool cannot do: the texts and copyright lines of the third-party crates are not in the
# dependency graph metadata. Printed at the end of every report and written into the NOTICE skeleton.
RELEASE_STEP = (
    "TODO(owner): release-time step. This report and the NOTICE skeleton list the crates, the licence chosen for each and the\n"
    "duties; they do NOT contain the licence texts or the copyright lines of the third-party crates. Before any release,\n"
    "produce THIRD_PARTY_NOTICES (the full texts, the copyright lines and the NOTICE files the crates ship, for every crate\n"
    "listed, including the files named by the exceptions of the policy) with a release-time tool of the owner's choice,\n"
    "and ship it with every release asset. Until then NOTICE is not a complete third-party notice."
)


def notice_text(rows, manifest):
    third = [r for r in rows if r["cls"] != "dev"]
    lines = [
        "Vezha agent",
        "Copyright <YEAR> <COPYRIGHT HOLDER (owner to fill in before publication)>",
        "",
        "Licensed under the Apache License, Version 2.0 (see LICENSE).",
        "",
        "This product includes third-party software under the licences below. THIS FILE IS A SKELETON,",
        "generated by scripts/public-export/licences.sh from the dependency graph of %s." % manifest,
        "It names the crates, the licence chosen for each and the duties; it does not carry their licence",
        "texts or copyright lines.",
        "",
        RELEASE_STEP,
        "",
    ]
    duty_rows = [r for r in third if r["verdict"] in ("OBLIGATION", "EXCEPTION")]
    if duty_rows:
        lines += ["== Components with a licence duty ==", ""]
        for r in duty_rows:
            lines.append("- %s %s  [%s]  %s" % (r["name"], r["version"], " AND ".join(r["chosen"]) or r["expr"], r["note"]))
            if r["repo"]:
                lines.append("    source: %s" % r["repo"])
        lines.append("")
    by = {}
    for r in third:
        by.setdefault(" AND ".join(r["chosen"]) if r["chosen"] else r["expr"], []).append(r)
    lines += ["== Third-party components by licence (%d crates) ==" % len(third), ""]
    for lic in sorted(by):
        lines.append("[%s] (%d)" % (lic, len(by[lic])))
        for r in by[lic]:
            lines.append("  %s %s%s" % (r["name"], r["version"], ("  " + r["repo"]) if r["repo"] else ""))
        lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--metadata", required=True, help="cargo metadata --format-version 1 output")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--manifest", default="Cargo.toml", help="manifest name shown in the report")
    ap.add_argument("--all", action="store_true", help="list every crate, not only the flagged ones")
    ap.add_argument("--tsv", help="write every row to this file")
    ap.add_argument("--notice", help="write the NOTICE skeleton to this file")
    ap.add_argument("--strict", action="store_true", help="dev-only crates and stale exceptions fail too")
    args = ap.parse_args()
    try:
        with open(args.metadata, encoding="utf-8") as fh:
            meta = json.load(fh)
        with open(args.policy, "rb") as fh:
            policy = Policy(tomllib.load(fh))
    except (OSError, ValueError, tomllib.TOMLDecodeError) as err:
        print("licence_report: %s" % err, file=sys.stderr)
        return 2
    if "packages" not in meta:
        print("licence_report: the metadata has no `packages` (not cargo metadata JSON)", file=sys.stderr)
        return 2
    rows, stale = build_rows(meta, policy)

    print("licence report: %s  (%d third-party crates: %d normal, %d build-only, %d dev-only)" % (
        args.manifest, len(rows), *[sum(1 for r in rows if r["cls"] == c) for c in ("normal", "build", "dev")]))
    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print("verdicts: " + ", ".join("%s %d" % (k, counts[k]) for k in sorted(counts)))
    by = {}
    for r in rows:
        key = " AND ".join(r["chosen"]) if r["chosen"] else r["expr"]
        by[key] = by.get(key, 0) + 1
    print("\nchosen licence (count)")
    print(fmt_table([[k, v] for k, v in sorted(by.items(), key=lambda kv: (-kv[1], kv[0]))], ["licence", "crates"]))
    shown = rows if args.all else [r for r in rows if r["verdict"] != "ALLOW" or r["note"]]
    print("\n%s" % ("all crates" if args.all else "flagged crates (verdict other than plain ALLOW)"))
    if shown:
        print(fmt_table([[r["name"], r["version"], r["cls"], r["expr"], r["verdict"], r["note"]] for r in shown],
                        ["crate", "version", "class", "licence", "verdict", "note"]))
    else:
        print("(none)")
    for e in stale:
        print("\nstale exception (matches no crate in this graph): %s %s" % (e["crate"], e.get("version", "")))
    if args.tsv:
        with open(args.tsv, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("crate\tversion\tclass\tlicence\tchosen\tverdict\tnote\n")
            for r in rows:
                fh.write("\t".join([r["name"], r["version"], r["cls"], r["expr"], " AND ".join(r["chosen"]), r["verdict"], r["note"]]) + "\n")
    if args.notice:
        with open(args.notice, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(notice_text(rows, args.manifest))
    print("\n" + RELEASE_STEP)
    shipped_bad = [r for r in rows if r["verdict"] in ("DENY", "UNKNOWN") and r["cls"] != "dev"]
    dev_bad = [r for r in rows if r["verdict"] in ("DENY", "UNKNOWN") and r["cls"] == "dev"]
    bad = bool(shipped_bad) or (args.strict and (dev_bad or stale))
    print("\nRESULT: %s (%d blocking, %d dev-only flagged, %d stale exceptions)" % (
        "FAIL" if bad else "PASS", len(shipped_bad), len(dev_bad), len(stale)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
