#!/usr/bin/env python3
"""Baseline helper for the CI gates (VEZHA-50). Standard library only.

Used by clippy-gate.sh, fmt-gate.sh and audit-gate.sh; not meant to be run by hand
(see ci/README.md). Two baseline shapes:

* counted entries (clippy, rustfmt of the agent): one line `<count> <lint> <file>`.
  A gate fails when an entry is new or its count went up; a vanished or lower entry
  is tolerated (and reported, so the baseline can be tightened).
* advisory entries (cargo audit): `<ID> <crate>` lines preceded by `#` comment lines that carry
  the WAIVER RECORD of the advisory (rulebook 5.3.3): Waiver, Scope, Rationale, Risk, Controls,
  Expires, Approval and Follow-up, one `# Field: value` line each (AUDIT_WAIVER_FIELDS). Entry lines
  that follow each other without a blank line share the comment block above them (one waiver for
  a family of advisories). A gate fails on an (ID, crate) pair that is not in the baseline, on a
  reported pair whose waiver record is incomplete, and on a reported pair whose `Expires` date is
  reached (the waiver is expired AT that date, rulebook 5.3.3.1); a fixed one is tolerated.
* banned crates (ci/baselines/banned-crates.txt): one crate name per line with its reason
  in the comment lines above it. A gate fails when a lockfile lists one of them, whether
  or not an advisory is open for it (an advisory can be withdrawn; the decision to leave
  the crate stays).
"""
import collections
import datetime
import json
import os
import re
import sys


def die(message, code=2):
    print(message, file=sys.stderr)
    sys.exit(code)


# --------------------------------------------------------------------------- counted


def open_baseline(path):
    """Open a baseline file, or stop with ONE clear line (no traceback) when it is missing."""
    try:
        return open(path, encoding="utf-8")
    except OSError as error:
        die(f"baseline file {path} cannot be read ({error.strerror}); create it with the gate's --refresh option (ci/README.md)")


def read_counted(path):
    entries = {}
    with open_baseline(path) as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) != 3 or not parts[0].isdigit():
                die(f"{path}:{number}: expected '<count> <lint> <file>', got: {line}")
            key = (parts[1], parts[2])
            if key in entries:
                die(f"{path}:{number}: duplicate entry for '{parts[1]} {parts[2]}' (a duplicate would silently replace the earlier count)")
            entries[key] = int(parts[0])
    return entries


def format_counted(entries):
    return [f"{n} {lint} {file}" for (lint, file), n in sorted(entries.items(), key=lambda kv: (kv[0][1], kv[0][0]))]


def clippy_summary(stream):
    """cargo --message-format=json -> {(lint, file): count}.

    One warning is one unique (lint, primary-span file, line, column): `--all-targets`
    reports the same source location once per target (lib, bin, test), which must count once.
    """
    seen = set()
    counts = collections.Counter()
    finished = None  # the success flag of cargo's `build-finished` message
    artifacts = 0
    for number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            die(f"clippy output is not cargo JSON (line {number}: {line.strip()[:80]!r}): refusing to read it as 'no warnings'", 1)
        if not isinstance(record, dict):
            die(f"clippy output is not cargo JSON (line {number} is not an object): refusing to read it as 'no warnings'", 1)
        if record.get("reason") == "compiler-artifact":
            artifacts += 1
        elif record.get("reason") == "build-finished":
            finished = record.get("success")
        if record.get("reason") != "compiler-message":
            continue
        message = record["message"]
        if message.get("level") not in ("warning", "error"):
            continue
        code = (message.get("code") or {}).get("code")
        primary = [s for s in message.get("spans", []) if s.get("is_primary")]
        if not code or not primary:
            continue
        span = primary[0]
        key = (code, span["file_name"], span["line_start"], span["column_start"])
        if key in seen:
            continue
        seen.add(key)
        counts[(code, span["file_name"])] += 1
    # Fail closed: an empty, truncated or garbled report must never look like "all warnings fixed".
    if finished is not True:
        die("clippy produced no usable report: no `build-finished` message with success=true "
            f"(got {finished!r}; {artifacts} compiler-artifact messages): refusing to read it as 'no warnings'", 1)
    if artifacts == 0:
        die("clippy produced no usable report: no `compiler-artifact` message, nothing was checked", 1)
    return counts


def fmt_summary(text, cwd):
    """`cargo fmt --check` output -> {('rustfmt', file): number of diff lines (`-` plus `+`)}.

    Lines, not hunks: a new unformatted line that lands inside or next to an existing hunk
    would not change the hunk count, but it always adds diff lines.
    """
    counts = collections.Counter()
    path = None
    for line in text.splitlines():
        if line.startswith("Diff in "):
            rest = line[len("Diff in "):]
            # `Diff in <path>:<line>:` (older rustfmt: `Diff in <path> at line <n>:`)
            if " at line " in rest:
                path = rest.split(" at line ", 1)[0]
            else:
                path = rest.rstrip(":").rsplit(":", 1)[0]
            path = os.path.relpath(path, cwd) if os.path.isabs(path) else path
            path = path.replace("\\", "/")
        elif path is not None and line.startswith(("-", "+")):
            counts[("rustfmt", path)] += 1
    return counts


def compare_counted(baseline, current, label, refresh_hint):
    worse = []
    better = []
    for key, now in sorted(current.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        was = baseline.get(key, 0)
        if now > was:
            worse.append((key, was, now))
        elif now < was:
            better.append((key, was, now))
    for key in sorted(baseline):
        if key not in current:
            better.append((key, baseline[key], 0))
    print(f"{label}: {sum(current.values())} in {len(current)} (lint, file) groups now; "
          f"baseline {sum(baseline.values())} in {len(baseline)}")
    if better:
        print(f"{len(better)} group(s) improved on the baseline (tolerated):")
        for (lint, file), was, now in better[:20]:
            print(f"  -{was - now}  {lint}  {file}  ({was} -> {now})")
        if len(better) > 20:
            print(f"  ... and {len(better) - 20} more")
        print(f"  Lock the improvement in: {refresh_hint}")
    if worse:
        print(f"FAIL: {len(worse)} group(s) are new or got worse than the baseline:")
        for (lint, file), was, now in worse:
            print(f"  +{now - was}  {lint}  {file}  ({was} -> {now})")
        print("Fix them. Only if the owner accepts the new finding(s), refresh the baseline and commit it:")
        print(f"  {refresh_hint}")
        return 1
    print("OK: nothing new relative to the baseline.")
    return 0


def header_of(path, default):
    """The leading comment block of an existing baseline (kept on refresh), else `default`."""
    lines = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            for raw in handle:
                if raw.startswith("#"):
                    lines.append(raw.rstrip("\n"))
                else:
                    break
        if lines:
            return lines
    return default.splitlines()


# --------------------------------------------------------------------------- audit


def audit_summary(document):
    """cargo audit --json -> {(id, crate): (kind, title)}; yanked crates have no advisory id."""
    found = {}
    for item in document.get("vulnerabilities", {}).get("list", []):
        advisory = item["advisory"]
        found[(advisory["id"], item["package"]["name"])] = ("vulnerability", advisory.get("title", ""))
    for kind, items in document.get("warnings", {}).items():
        for item in items:
            advisory = item.get("advisory") or {}
            identity = advisory.get("id") or "YANKED"
            title = advisory.get("title") or f"{item['package']['name']} {item['package']['version']} is yanked"
            found[(identity, item["package"]["name"])] = (kind, title)
    return found


def read_audit_baseline(path):
    """-> {(id, crate): [comment lines]} in file order.

    Entry lines with no blank line between them share the comment block above the first one."""
    entries = collections.OrderedDict()
    pending = []
    after_entry = False
    with open_baseline(path) as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                pending = []
                after_entry = False
            elif line.startswith("#"):
                if after_entry:
                    pending = []
                    after_entry = False
                pending.append(line)
            else:
                parts = line.split()
                if len(parts) != 2:
                    die(f"{path}:{number}: expected '<ID> <crate>', got: {line}")
                if (parts[0], parts[1]) in entries:
                    die(f"{path}:{number}: duplicate entry '{parts[0]} {parts[1]}'")
                entries[(parts[0], parts[1])] = pending
                after_entry = True
    return entries


AUDIT_WAIVER_FIELDS = ("Waiver", "Scope", "Rationale", "Risk", "Controls", "Expires", "Approval", "Follow-up")


def waiver_record(comments):
    """The `# Field: value` lines of a comment block -> {field: value}."""
    record = {}
    for line in comments:
        match = re.match(r"#\s*([A-Za-z][A-Za-z-]*):\s*(.*)$", line)
        if match and match.group(1) in AUDIT_WAIVER_FIELDS and match.group(1) not in record:
            record[match.group(1)] = match.group(2).strip()
    return record


def check_waivers(baseline, keys, today):
    """Problems of the waiver records of `keys` (the accepted pairs that cargo audit still reports):
    -> list of (key, problem). A missing or empty field, a TODO marker, an Expires that is not an ISO
    date, or an Expires that is today or in the past (a waiver is expired AT its date) each fail."""
    problems = []
    for key in sorted(keys):
        record = waiver_record(baseline[key])
        missing = [f for f in AUDIT_WAIVER_FIELDS if not record.get(f)]
        if missing:
            problems.append((key, "waiver record incomplete, missing: " + ", ".join(missing)))
            continue
        if any("TODO" in v for v in record.values()):
            problems.append((key, "waiver record still has a TODO"))
            continue
        try:
            expires = datetime.date.fromisoformat(record["Expires"])
        except ValueError:
            problems.append((key, f"Expires is not a YYYY-MM-DD date: {record['Expires']!r}"))
            continue
        if today >= expires:
            problems.append((key, f"waiver {record['Waiver']} EXPIRED on {expires.isoformat()} (today {today.isoformat()}): "
                                  "renew with a fresh approval, or fix the advisory"))
    return problems


def read_audit_current(path):
    found = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            identity, crate, kind, title = line.rstrip("\n").split("\t", 3)
            found[(identity, crate)] = (kind, title)
    return found


def compare_audit(baseline, current, label, refresh_hint, today=None):
    today = today or datetime.date.today()
    new = sorted(key for key in current if key not in baseline)
    fixed = sorted(key for key in baseline if key not in current)
    print(f"{label}: {len(current)} advisory entries now (id, crate); baseline {len(baseline)}")
    if fixed:
        print(f"{len(fixed)} baseline entr{'y is' if len(fixed) == 1 else 'ies are'} no longer reported (fixed; tolerated):")
        for identity, crate in fixed:
            print(f"  -  {identity}  {crate}")
        print(f"  Drop them from the baseline: {refresh_hint}")
    if new:
        print(f"FAIL: {len(new)} advisory entr{'y is' if len(new) == 1 else 'ies are'} not in the baseline:")
        for key in new:
            kind, title = current[key]
            print(f"  +  {key[0]}  {key[1]}  [{kind}]  {title}")
            if key[0].startswith("RUSTSEC"):
                print(f"     https://rustsec.org/advisories/{key[0]}.html")
        print("Upgrade or remove the dependency. Only if the owner accepts the risk, add the entry WITH its reason:")
        print(f"  {refresh_hint}   (then replace the generated TODO comment with the reason and commit)")
        return 1
    problems = check_waivers(baseline, [key for key in current if key in baseline], today)
    if problems:
        print(f"FAIL: {len(problems)} accepted advisory entr{'y has' if len(problems) == 1 else 'ies have'} no valid waiver record (rulebook 5.3.3):")
        for key, problem in problems:
            print(f"  !  {key[0]}  {key[1]}  {problem}")
        print("Every accepted advisory needs these comment lines above it: " + ", ".join(f"'# {f}: ...'" for f in AUDIT_WAIVER_FIELDS) + ".")
        return 1
    print("OK: no advisory outside the baseline, every accepted advisory has a valid waiver record.")
    return 0


# --------------------------------------------------------------------------- banned crates


def read_banned(path):
    """-> {crate: [comment lines]}: one crate name per line, the reason in the comment lines above it."""
    entries = collections.OrderedDict()
    pending = []
    with open_baseline(path) as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                pending = []
            elif line.startswith("#"):
                pending.append(line)
            else:
                if len(line.split()) != 1:
                    die(f"{path}:{number}: expected one crate name, got: {line}")
                if line.strip() in entries:
                    die(f"{path}:{number}: duplicate entry '{line.strip()}'")
                if not pending:
                    die(f"{path}:{number}: '{line.strip()}' has no reason (comment lines above it are required)")
                entries[line.strip()] = pending
                pending = []
    return entries


def read_lock_packages(path):
    """-> the set of package names in a Cargo.lock ([[package]] tables); stops when the file is not one."""
    names = set()
    try:
        handle = open(path, encoding="utf-8")
    except OSError as error:
        die(f"lockfile {path} cannot be read ({error.strerror})")
    with handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if line.startswith('name = "') and line.endswith('"'):
                names.add(line[len('name = "') : -1])
    if not names:
        die(f"lockfile {path} lists no package: not a Cargo.lock?")
    return names


def compare_banned(banned, packages, label):
    hits = [crate for crate in banned if crate in packages]
    if hits:
        print(f"FAIL: {label}: {len(hits)} banned crate{'' if len(hits) == 1 else 's'} in the lockfile:")
        for crate in hits:
            print(f"  +  {crate}")
            for comment in banned[crate]:
                print(f"     {comment}")
        print("Remove the dependency (cargo tree -i <crate> shows who needs it). The list is ci/baselines/banned-crates.txt.")
        return 1
    print(f"{label}: OK, none of the {len(banned)} banned crates is in the lockfile.")
    return 0


def write_audit_baseline(path, current, header):
    old = read_audit_baseline(path) if os.path.exists(path) else {}
    today = datetime.date.today().isoformat()
    out = list(header_of(path, header))
    out.append("")
    previous = None
    for key in sorted(current, key=lambda k: (k[1], k[0])):
        kind, title = current[key]
        comments = old.get(key)
        if comments is None:
            comments = [f"# TODO(owner): waiver record required (rulebook 5.3.3). Added by --refresh on {today}: [{kind}] {title}"]
        if previous is not None and comments == previous:
            out.pop()  # no blank line: the entry joins the waiver block above it
        else:
            out.extend(comments)
        out.append(f"{key[0]} {key[1]}")
        out.append("")
        previous = comments
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(out).rstrip("\n") + "\n")


# --------------------------------------------------------------------------- cli


def main(argv):
    if len(argv) < 2:
        die(__doc__)
    command = argv[1]
    if command == "clippy-summary":
        for line in format_counted(clippy_summary(sys.stdin)):
            print(line)
    elif command == "fmt-summary":  # fmt-summary <cwd>  (stdin: cargo fmt --check output)
        for line in format_counted(fmt_summary(sys.stdin.read(), argv[2])):
            print(line)
    elif command == "compare-counted":  # <baseline> <current> <label> <refresh-hint>
        sys.exit(compare_counted(read_counted(argv[2]), read_counted(argv[3]), argv[4], argv[5]))
    elif command == "refresh-counted":  # <baseline> <current> <default-header>
        baseline, current, default = argv[2], read_counted(argv[3]), argv[4]
        body = format_counted(current)
        text = "\n".join(header_of(baseline, default) + body) + "\n"
        os.makedirs(os.path.dirname(baseline), exist_ok=True)
        with open(baseline, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print(f"wrote {baseline}: {sum(current.values())} in {len(current)} groups")
    elif command == "audit-summary":  # stdin: cargo audit --json
        document = json.load(sys.stdin)
        for (identity, crate), (kind, title) in sorted(audit_summary(document).items(), key=lambda kv: (kv[0][1], kv[0][0])):
            print(f"{identity}\t{crate}\t{kind}\t{title.replace(chr(9), ' ').replace(chr(10), ' ')}")
    elif command == "compare-audit":  # <baseline> <current-tsv> <label> <refresh-hint> [--today YYYY-MM-DD]
        today = None
        if len(argv) > 6:  # only the self-test (test-audit-gate.sh) passes a date; audit-gate.sh never does
            if len(argv) != 8 or argv[6] != "--today":
                die(f"unexpected arguments: {argv[6:]}")
            today = datetime.date.fromisoformat(argv[7])
        sys.exit(compare_audit(read_audit_baseline(argv[2]), read_audit_current(argv[3]), argv[4], argv[5], today))
    elif command == "check-banned":  # <banned-crates.txt> <Cargo.lock> <label>
        sys.exit(compare_banned(read_banned(argv[2]), read_lock_packages(argv[3]), argv[4]))
    elif command == "refresh-audit":  # <baseline> <current-tsv> <default-header>
        current = read_audit_current(argv[3])
        write_audit_baseline(argv[2], current, argv[4])
        print(f"wrote {argv[2]}: {len(current)} entries")
    else:
        die(f"unknown command {command}")


if __name__ == "__main__":
    main(sys.argv)
