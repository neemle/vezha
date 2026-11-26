#!/usr/bin/env python3
"""Baseline governance helper (VEZHA-184, findings F1/F2/F3 of the VEZHA-50 TL review). Standard library only.

Used by baseline-guard.sh (the pull-request check) and, for `no-slack`, by clippy-gate.sh and
fmt-gate.sh. It is deliberately independent of baseline.py (which reads and writes the same files for
the gates): a baseline edit is checked by code that does not share a bug with the code that wrote it.

  baseline_guard.py guard [--accepted] <base-dir> <head-dir>
      Compare every file of ci/baselines as it is on the base branch (<base-dir>) with the proposed
      one (<head-dir>). Exit 0 nothing weaker, 1 something weaker (printed), 2 unreadable input.
      With --accepted (the label `baseline-accepted`) the findings are printed as ACCEPTED and the
      exit is 0; an unreadable file still fails.
  baseline_guard.py no-slack <baseline> <current> <label> <hint>
      Fail when a counted entry of <baseline> is higher than in <current> (an improvement the
      baseline does not record yet) or has vanished: the baseline must be refreshed in the same PR.

What counts as weaker, per file kind (by file name):

  clippy-*.txt, fmt-*.txt  `<count> <lint> <file>`. Per (lint, crate) the total may not rise. A crate is
                           `crates/<name>/...` of the backend, one crate for the agent. Moving lines
                           between FILES of a crate (new groups, higher and lower counts) is fine as
                           long as no (lint, crate) total rises: the move-invariant refresh. A lint
                           that is new in a crate is a rise from 0, whatever the file.
  audit-*.txt              `<RUSTSEC id> <crate>`. A pair that is not in the base is a new advisory.
  banned-crates.txt        one crate per line. A removed crate is weaker (the policy needs the owner).
  arch-baseline.txt        `<count> <rule> <file>` = ci/arch/baseline.txt of the architecture gate (VEZHA-39 A2 QA fix).
                           Per (rule, FILE) group the count may not rise and no group may be new: a MOVE of a
                           violation to another file is a new group, i.e. exactly the violation the gate is for
                           (the clippy rule above tolerates a move; this one does not). A decrease is fine. A base
                           branch that has no such file yet (the change that introduces it) compares with nothing.
  test-floor.txt           `<tier> <n>`. A lower or removed floor is weaker (raising is the normal edit).
  every file               a `TODO(owner)` line that the base does not have (an advisory accepted
                           without a reason); a deleted file; a file of an unknown kind.
"""
import collections
import os
import sys


def die(message, code=2):
    print(message, file=sys.stderr)
    sys.exit(code)


def read_lines(path):
    """The lines of a baseline file; a missing file is None (new on one side), an unreadable one stops."""
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return [raw.rstrip("\r\n") for raw in handle]
    except (OSError, UnicodeDecodeError) as error:
        die(f"baseline-guard: {path} cannot be read ({error})")


# ci/arch/baseline.txt is handed to the guard under this name by baseline-guard.sh (the guard reads flat directories)
ARCH_NAME = "arch-baseline.txt"


def kind_of(name):
    if name.startswith(("clippy-", "fmt-")) and name.endswith(".txt"):
        return "counted"
    if name.startswith("audit-") and name.endswith(".txt"):
        return "audit"
    if name == "banned-crates.txt":
        return "banned"
    if name == "test-floor.txt":
        return "floor"
    if name == ARCH_NAME:
        return "arch"
    return None


def parse_counted(path, lines):
    entries = {}
    for number, line in enumerate(lines or [], 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(None, 2)
        if len(parts) != 3 or not parts[0].isdigit():
            die(f"baseline-guard: {path}:{number}: expected '<count> <lint> <file>', got: {text}")
        key = (parts[1], parts[2])
        if key in entries:
            die(f"baseline-guard: {path}:{number}: duplicate entry for '{parts[1]} {parts[2]}'")
        entries[key] = int(parts[0])
    return entries


def parse_pairs(path, lines, what):
    """audit: `<id> <crate>` -> set of pairs; banned: `<crate>` -> set of names."""
    entries = set()
    width = 2 if what == "audit" else 1
    for number, line in enumerate(lines or [], 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if len(parts) != width:
            die(f"baseline-guard: {path}:{number}: expected {width} field(s), got: {text}")
        entries.add(tuple(parts) if width == 2 else parts[0])
    return entries


def parse_floor(path, lines):
    entries = {}
    for number, line in enumerate(lines or [], 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if len(parts) != 2 or not parts[1].isdigit():
            die(f"baseline-guard: {path}:{number}: expected '<tier> <n>', got: {text}")
        entries[parts[0]] = int(parts[1])
    return entries


def crate_of(file):
    """`crates/<name>/...` -> name; anything else (the agent, a root crate) -> '.'."""
    parts = file.replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[0] == "crates":
        return parts[1]
    return "."


def totals(entries):
    result = collections.Counter()
    for (lint, file), count in entries.items():
        result[(lint, crate_of(file))] += count
    return result


def check_counted(name, base, head):
    findings = []
    base_totals, head_totals = totals(base), totals(head)
    for key in sorted(head_totals):
        was, now = base_totals.get(key, 0), head_totals[key]
        if now > was:
            lint, crate = key
            where = "" if crate == "." else f" in crate {crate}"
            findings.append(f"{name}: {lint}{where} rose {was} -> {now} (+{now - was}); "
                            "a lint that is new in a crate counts as a rise from 0")
    moved = [key for key in head if key not in base]
    note = ""
    if moved and not findings:
        note = f"{name}: {len(moved)} group(s) are new but every (lint, crate) total is the same or lower: a move, fine"
    return findings, note


def check_arch(name, base, head):
    """The architecture baseline may only shrink: per (rule, file) group no new group and no higher count. Unlike the
    clippy rule there is NO totals-per-crate tolerance: a violation moved to another file is a new group and fails
    (that is the violation the architecture gate exists to catch); a fixed one (a lower count, a removed group) is fine."""
    findings = []
    for key in sorted(head, key=lambda k: (k[1], k[0])):
        rule, file = key
        now = head[key]
        if key not in base:
            findings.append(f"{name}: new group '{rule} {file}' ({now}); the architecture baseline may not gain a group "
                            "(a violation that was moved to another file is a new violation)")
        elif now > base[key]:
            findings.append(f"{name}: {rule} {file} rose {base[key]} -> {now} (+{now - base[key]})")
    return findings


def check_pairs(name, base, head, what):
    findings = []
    if what == "audit":
        for identity, crate in sorted(head - base):
            findings.append(f"{name}: new advisory {identity} {crate} (an accepted advisory needs the owner)")
    else:
        for crate in sorted(base - head):
            findings.append(f"{name}: banned crate {crate} removed (the policy: only with the owner's decision)")
    return findings


def check_floor(name, base, head):
    findings = []
    for tier in sorted(base):
        if tier not in head:
            findings.append(f"{name}: floor {tier} removed (was {base[tier]})")
        elif head[tier] < base[tier]:
            findings.append(f"{name}: floor {tier} lowered {base[tier]} -> {head[tier]}")
    return findings


def check_todo(name, base_lines, head_lines):
    """A TODO(owner) line that the base does not have: a reason that nobody wrote."""
    have = collections.Counter(line.strip() for line in (base_lines or []) if "TODO(owner)" in line)
    findings = []
    for line in head_lines or []:
        if "TODO(owner)" in line:
            text = line.strip()
            if have[text] > 0:
                have[text] -= 1
            else:
                findings.append(f"{name}: new TODO(owner): {text[:110]}")
    return findings


def guard(base_dir, head_dir, accepted):
    names = set()
    for directory in (base_dir, head_dir):
        if os.path.isdir(directory):
            names.update(n for n in os.listdir(directory) if os.path.isfile(os.path.join(directory, n)))
    if not names - {ARCH_NAME}:
        die(f"baseline-guard: no baseline file in {base_dir} or {head_dir}: nothing was compared (refusing to read that as 'nothing weaker')")
    findings, notes = [], []
    for name in sorted(names):
        base_path, head_path = os.path.join(base_dir, name), os.path.join(head_dir, name)
        base_lines, head_lines = read_lines(base_path), read_lines(head_path)
        if head_lines is None:
            findings.append(f"{name}: the baseline file is deleted (a gate that reads it fails closed; deleting it needs the owner)")
            continue
        kind = kind_of(name)
        if kind is None:
            findings.append(f"{name}: unknown baseline kind (the guard cannot tell what 'weaker' means; teach scripts/ci/baseline_guard.py)")
            continue
        if kind == "counted":
            more, note = check_counted(name, parse_counted(base_path, base_lines), parse_counted(head_path, head_lines))
            findings += more
            if note:
                notes.append(note)
        elif kind == "arch":
            head_entries = parse_counted(head_path, head_lines)
            if base_lines is None:
                notes.append(f"{name}: not on the base branch yet (the change that introduces it): nothing to compare with")
            else:
                findings += check_arch(name, parse_counted(base_path, base_lines), head_entries)
        elif kind in ("audit", "banned"):
            findings += check_pairs(name, parse_pairs(base_path, base_lines, kind), parse_pairs(head_path, head_lines, kind), kind)
        else:
            findings += check_floor(name, parse_floor(base_path, base_lines), parse_floor(head_path, head_lines))
        findings += check_todo(name, base_lines, head_lines)
    for note in notes:
        print(f"baseline-guard: {note}")
    if findings:
        label = "ACCEPTED (label baseline-accepted)" if accepted else "FAIL"
        print(f"baseline-guard: {label}: {len(findings)} change(s) make a baseline weaker than on the base branch:")
        for finding in findings:
            print(f"  - {finding}")
        if accepted:
            return 0
        print("A baseline may only get stricter or move lines between files. If the owner accepts the change, add the "
              "label `baseline-accepted` to the PR and re-run it with a new push or by closing and reopening it "
              "(a re-run of the job keeps the old label list). See ci/README.md, 'Baseline governance'.")
        return 1
    print(f"baseline-guard: OK: {len(names)} baseline file(s) checked, none weaker than the base branch")
    return 0


def no_slack(baseline_path, current_path, label, hint):
    baseline = parse_counted(baseline_path, read_lines(baseline_path))
    current = parse_counted(current_path, read_lines(current_path))
    better = []
    for key in sorted(baseline, key=lambda k: (k[1], k[0])):
        now = current.get(key, 0)
        if now < baseline[key]:
            better.append((key, baseline[key], now))
    if better:
        print(f"{label}: FAIL: {len(better)} group(s) are better than the baseline records (no slack: the baseline must be "
              "refreshed in the same change, otherwise a later regression hides in the room that was freed):")
        for (lint, file), was, now in better[:30]:
            print(f"  -{was - now}  {lint}  {file}  ({was} -> {now})")
        if len(better) > 30:
            print(f"  ... and {len(better) - 30} more")
        print(f"Lock the improvement in: {hint}")
        return 1
    print(f"{label}: no slack (every baseline entry equals the current count or is unchanged)")
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "guard":
        rest = argv[2:]
        accepted = False
        if rest and rest[0] == "--accepted":
            accepted, rest = True, rest[1:]
        if len(rest) != 2:
            die("usage: baseline_guard.py guard [--accepted] <base-dir> <head-dir>")
        sys.exit(guard(rest[0], rest[1], accepted))
    if len(argv) == 6 and argv[1] == "no-slack":
        sys.exit(no_slack(argv[2], argv[3], argv[4], argv[5]))
    die(__doc__)


if __name__ == "__main__":
    main(sys.argv)
