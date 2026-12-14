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
  arch-config.toml         ci/arch/architecture.toml of the architecture gate (VEZHA-39 A2 TL fix): the CONFIG decides what the
                           baseline counts, so it may only get stricter. Weaker: `informational_rules` gains a name,
                           `size_limit_lines` rises, `sql_adapter_globs` / `infra_allowed_layers` gain an entry,
                           `banned_crates_file` points elsewhere, a `workspace_manifests` entry goes, a layer's `same_layer`
                           goes from deny to allow, an `[[edge]]` is new, a (layer, crate) pair of `[[forbid]]` is gone
                           (removed or narrowed), an `[[allow_sql]]` / `[[ignore]]` / `[[test_glob]]` entry is new or its
                           `expires` is later, `sql_migration_globs` / `sql_file_skip_dirs` (S-RAW-0) gain an entry, a
                           `[[sql_file_allow]]` operator script is new, S-RAW-0b: `no_sql_waivers` goes from true to anything
                           else, `sql_binding_globs` / `sql_operator_tokens` / `process_spawn_globs` / `ffi_extern_globs` gain an
                           entry, S-RAW-0d: `sql_library_files` (the typed function library whose binding macros both gates count as
                           zero) gains a file (the gates themselves stop when the listed file does not exist or holds more than
                           typed declarations, so the owner reviews only the decision to extend the library), `db_crate_names` / `db_crate_name_parts` lose one, a `[[db_crate_allow]]` entry or a crate in
                           one is new, a `[[rust_out_of_scope]]` directory is new, S-RAW-0f: an `[[inert_connection_impl]]` (the one
                           `impl SimpleConnection` that executes nothing, pinned by file, type and tokens) is new or its tokens changed,
                           a `[[module]]` glob or a `[[crate]]` is mapped to
                           another layer. A new `[[module]]` / `[[crate]]` / `[[layer]]` entry is free (new files must be mapped), tightening is
                           free. An unparseable file or a wrong shape fails closed (exit 2); a base branch without the file
                           compares with nothing. The label `baseline-accepted` accepts the findings like any other.
  sql-lint.txt             `<count> <disallowed path> <file>` = ci/baselines/sql-lint.txt, the PIN of the places that may still hold a raw-SQL
                           call that clippy resolves (S-RAW-0c, scripts/ci/check-sql-lint.sh). The rule of the architecture baseline: per
                           (path, file) group no new group and no higher count (a call moved to another file is a new group).
  sql-lint-config.toml     ci/sql-lint/clippy.toml (S-RAW-0c): the disallowed paths. A path of `disallowed-methods` / `-types` / `-macros` that
                           the base has and the head lacks is weaker (the compiler stops reporting it).
  sql-lint-uncompiled.txt, sql-lint-data.txt   ci/sql-lint/uncompiled-allow.txt and compiled-data-allow.txt: the files that the compiled-set
                           check lets through. A line the base does not have is weaker.
  sql-lint-inventory.txt   ci/sql-lint/inventory.txt: an entry that is `listed` on the base and not `listed` on the head is weaker (an entry
                           point of a SQL crate that was disallowed is declared safe); new lines are reviewed in the PR.
  sql-macros.txt, sql-text.txt   `<count> <macro | hash> <file>` (S-RAW-0e): the pinned invocations of the diesel macros whose expansion the compiler guard
                           ignores, and the hashes of the SQL literals the scan counts. The rule of the architecture baseline: no new group, no higher count.
  sql-library.txt          the typed function library pinned by binding (S-RAW-0e): a line that the base does not have is a new or changed binding.
  guard-paths.txt, cargo-manifests.txt, cargo-locks.txt   handed over by baseline-guard.sh (S-RAW-0e, QA finding 7 of round 3): the guard code that changed since
                           the merge base (every path is a finding), the Cargo manifests (a new dependency, or one that became git / path / another registry / renamed,
                           is a finding) and the Cargo.lock files (a new package that is not from crates.io is a finding). The arch config also needs the owner for a new
                           [[crate]], a package added to [[db_dependents_allow]] and a source added to settings.cargo_allowed_sources; inventory.txt for a new `safe:` line.
  test-floor.txt           `<tier> <n>`. A lower or removed floor is weaker (raising is the normal edit).
  migration-hashes.txt     `<set>/<directory>/<file> <length> <hash>` = the released migration hashes of the Postgres adapter
                           (the file `released-hashes.txt` next to the migration directories), handed over under this
                           name by baseline-guard.sh. APPEND-ONLY: a line of the base that is gone or
                           changed is a released migration that was edited or removed (diesel records no checksum, so the edit
                           would change a new database and not a migrated one); a new line (a new migration) is the normal edit.
  every file              a `TODO(owner)` line that the base does not have (an advisory accepted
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
# ci/arch/architecture.toml is handed over under this name (VEZHA-39 A2 TL fix, finding 1)
ARCH_CONFIG_NAME = "arch-config.toml"
SQL_CONFIG_NAME = "sql-lint-config.toml"
SQL_LIST_NAMES = ("sql-lint-uncompiled.txt", "sql-lint-data.txt")
SQL_INVENTORY_NAME = "sql-lint-inventory.txt"
# S-RAW-0e (QA finding 7 of round 3): handed over by baseline-guard.sh under these reserved names, which are not files of ci/baselines
GUARD_PATHS_NAME = "guard-paths.txt"  # the guard code that changed since the merge base (one path per line)
CARGO_MANIFESTS_NAME = "cargo-manifests.txt"  # the tracked Cargo.toml of the judged workspaces, `### <path>` then the text
CARGO_LOCKS_NAME = "cargo-locks.txt"  # their Cargo.lock files, the same way
HANDED_OVER = (GUARD_PATHS_NAME, CARGO_MANIFESTS_NAME, CARGO_LOCKS_NAME)
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# the released migration hashes of the Postgres adapter are handed over under this name
HASHES_NAME = "migration-hashes.txt"


def kind_of(name):
    if name.startswith(("clippy-", "fmt-")) and name.endswith(".txt"):
        return "counted"
    if name.startswith("audit-") and name.endswith(".txt"):
        return "audit"
    if name == "banned-crates.txt":
        return "banned"
    if name == "test-floor.txt":
        return "floor"
    if name == ARCH_NAME or name in ("sql-lint.txt", "sql-macros.txt", "sql-text.txt"):
        return "arch"
    if name == "sql-library.txt":
        return "sql-library"
    if name == GUARD_PATHS_NAME:
        return "guard-paths"
    if name == CARGO_MANIFESTS_NAME:
        return "cargo-manifests"
    if name == CARGO_LOCKS_NAME:
        return "cargo-locks"
    if name == SQL_CONFIG_NAME:
        return "sql-config"
    if name in SQL_LIST_NAMES:
        return "sql-list"
    if name == SQL_INVENTORY_NAME:
        return "sql-inventory"
    if name == ARCH_CONFIG_NAME:
        return "arch-config"
    if name == HASHES_NAME:
        return "migration-hashes"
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


def read_toml(path):
    """The parsed ci/arch/architecture.toml; unreadable or not TOML stops (exit 2, fail closed: never 'nothing weaker')."""
    try:
        import tomllib
    except ImportError:
        die("baseline-guard: python3 >= 3.11 (tomllib) is needed to read ci/arch/architecture.toml; refusing to skip the check")
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        die(f"baseline-guard: {path} cannot be parsed as TOML ({error})")


def shape(path, ok, what):
    if not ok:
        die(f"baseline-guard: {path}: {what}")


def table_list(path, config, key):
    """[[key]] entries: a list of tables, absent = empty."""
    value = config.get(key, [])
    shape(path, isinstance(value, list) and all(isinstance(v, dict) for v in value), f"'{key}' must be an array of tables")
    return value


def str_list(path, table, key):
    value = table.get(key, [])
    shape(path, isinstance(value, list) and all(isinstance(v, str) for v in value), f"'{key}' must be an array of strings")
    return value


def date_later(head, base):
    """True when `head` is a later date than `base`; an odd format counts as later (it cannot be proven not weaker)."""
    def iso(v):
        return isinstance(v, str) and len(v) == 10 and v[4] == "-" and v[7] == "-" and v.replace("-", "").isdigit()
    if iso(head) and iso(base):
        return head > base
    return head != base


def arch_layers(path, config):
    out = {}
    for entry in table_list(path, config, "layer"):
        shape(path, isinstance(entry.get("name"), str), "a [[layer]] has no string 'name'")
        out[entry["name"]] = entry.get("same_layer", "allow")
    return out


def arch_pairs(path, config, kind, source, target):
    out = set()
    for entry in table_list(path, config, kind):
        shape(path, isinstance(entry.get(source), str) and isinstance(entry.get(target), str),
              f"a [[{kind}]] needs string '{source}' and '{target}'")
        out.add((entry[source], entry[target]))
    return out


def arch_forbidden(path, config):
    out = set()
    for entry in table_list(path, config, "forbid"):
        for layer in str_list(path, entry, "layers"):
            for crate in str_list(path, entry, "crates"):
                out.add((layer, crate))
    return out


def arch_keyed(path, config, kind, fields):
    out = {}
    for entry in table_list(path, config, kind):
        shape(path, all(isinstance(entry.get(f), str) for f in fields), f"a [[{kind}]] needs string {', '.join(fields)}")
        out[tuple(entry[f] for f in fields)] = entry
    return out


def check_arch_config(name, base_path, head_path):
    """ci/arch/architecture.toml may only get stricter: it decides WHAT the architecture gate counts and allows, and the
    check of ci/arch/baseline.txt alone cannot see it (a rule moved to informational_rules makes the gate stop counting
    and the baseline FALL, which that check accepts). The list of what is weaker is in the docstring of this file."""
    base, head = read_toml(base_path), read_toml(head_path)
    for path, config in ((base_path, base), (head_path, head)):
        shape(path, isinstance(config.get("settings", {}), dict), "'settings' must be a table")
    bs, hs = base.get("settings", {}), head.get("settings", {})
    findings = []

    for rule in sorted(set(str_list(head_path, hs, "informational_rules")) - set(str_list(base_path, bs, "informational_rules"))):
        findings.append(f"{name}: settings.informational_rules gains '{rule}' (the gate stops counting that rule)")
    old, new = bs.get("size_limit_lines"), hs.get("size_limit_lines")
    shape(base_path, isinstance(old, int) and not isinstance(old, bool), "settings.size_limit_lines must be an integer")
    shape(head_path, isinstance(new, int) and not isinstance(new, bool), "settings.size_limit_lines must be an integer")
    if new > old:
        findings.append(f"{name}: settings.size_limit_lines raised {old} -> {new}")
    # sql_migration_globs / sql_file_skip_dirs (S-RAW-0): a new migrations glob or a new skipped directory is a place where SQL
    # files stop being findings
    # S-RAW-0b: the places a typed binding, a process spawn or a foreign-function block may be declared, and the operators a binding may splice
    for key in ("sql_adapter_globs", "infra_allowed_layers", "sql_migration_globs", "sql_file_skip_dirs",
                "sql_binding_globs", "sql_operator_tokens", "process_spawn_globs", "ffi_extern_globs", "cargo_allowed_sources"):
        for entry in sorted(set(str_list(head_path, hs, key)) - set(str_list(base_path, bs, key))):
            findings.append(f"{name}: settings.{key} gains '{entry}' (an entry that is not on the base may be wider: it needs the owner)")
    # S-RAW-0d: the typed function library: the typed-binding macros of these files are counted as zero by both gates
    for entry in sorted(set(str_list(head_path, hs, "sql_library_files")) - set(str_list(base_path, bs, "sql_library_files"))):
        findings.append(f"{name}: settings.sql_library_files gains '{entry}' (the typed-binding macros of one more file are counted as zero: it needs the owner)")
    # S-RAW-0b: the lists that decide what a database crate IS shrink the gate when an entry goes; the waiver switch may not be turned off
    # S-RAW-0c: the lists of the resolved-graph check and the deny-list of SQL function names shrink the gate when an entry goes
    for key in ("db_crate_names", "db_crate_name_parts", "db_graph_manifests", "db_links", "db_description_parts", "sql_dangerous_functions"):
        for entry in sorted(set(str_list(base_path, bs, key)) - set(str_list(head_path, hs, key))):
            findings.append(f"{name}: settings.{key} loses '{entry}' (a crate of that name is no longer a database crate)")
    if bs.get("no_sql_waivers") is True and hs.get("no_sql_waivers") is not True:
        findings.append(f"{name}: settings.no_sql_waivers is no longer true (an [[allow_sql]] or an [[ignore]] of a no-raw-SQL rule is accepted again)")
    for entry in sorted(set(str_list(base_path, bs, "workspace_manifests")) - set(str_list(head_path, hs, "workspace_manifests"))):
        findings.append(f"{name}: settings.workspace_manifests loses '{entry}' (its workspace members are no longer checked)")
    if bs.get("banned_crates_file") != hs.get("banned_crates_file"):
        findings.append(f"{name}: settings.banned_crates_file changed {bs.get('banned_crates_file')!r} -> {hs.get('banned_crates_file')!r}")

    base_layers, head_layers = arch_layers(base_path, base), arch_layers(head_path, head)
    for layer, mode in sorted(base_layers.items()):
        if mode == "deny" and head_layers.get(layer, "deny") != "deny":
            findings.append(f"{name}: [[layer]] {layer}: same_layer goes from deny to {head_layers[layer]}")

    for source, target in sorted(arch_pairs(head_path, head, "edge", "from", "to") - arch_pairs(base_path, base, "edge", "from", "to")):
        findings.append(f"{name}: new [[edge]] {source} -> {target} (the layer may now depend on more)")

    for layer, crate in sorted(arch_forbidden(base_path, base) - arch_forbidden(head_path, head)):
        findings.append(f"{name}: [[forbid]] no longer forbids crate '{crate}' in layer '{layer}' (removed or narrowed)")

    # S-RAW-0c: `[[db_graph_allow]]` is keyed by manifest + its first member; any member or package that is new on the head is weaker
    base_graph = [(e.get("manifest"), tuple(e.get("members", [])), tuple(e.get("packages", []))) for e in table_list(base_path, base, "db_graph_allow")]
    base_members = {(m, mem): set(pk) for m, members, pk in base_graph for mem in members}
    for entry in table_list(head_path, head, "db_graph_allow"):
        shape(head_path, isinstance(entry.get("manifest"), str) and isinstance(entry.get("members"), list) and isinstance(entry.get("packages"), list),
              "a [[db_graph_allow]] needs a string 'manifest' and 'members' / 'packages' arrays")
        for member in entry["members"]:
            was = base_members.get((entry["manifest"], member))
            if was is None:
                findings.append(f"{name}: [[db_graph_allow]] {entry['manifest']} / {member} is a member that the base does not allow any database package (it needs the owner)")
                continue
            for package in sorted(set(entry["packages"]) - was):
                findings.append(f"{name}: [[db_graph_allow]] {entry['manifest']} / {member} gains the database package '{package}' (it needs the owner)")
    for kind, fields in (("allow_sql", ("file",)), ("ignore", ("file", "rule")), ("test_glob", ("glob",)),
                         ("sql_file_allow", ("file",)), ("rust_out_of_scope", ("dir",)), ("db_crate_allow", ("manifest",)),
                         ("db_dependents_allow", ("manifest",)), ("inert_connection_impl", ("file", "type"))):
        was, now = arch_keyed(base_path, base, kind, fields), arch_keyed(head_path, head, kind, fields)
        for key in sorted(now):
            label = " ".join(key)
            if key not in was:
                findings.append(f"{name}: new [[{kind}]] {label} (a new or reshaped entry may allow more files: it needs the owner)")
            elif kind in ("allow_sql", "ignore") and date_later(now[key].get("expires"), was[key].get("expires")):
                findings.append(f"{name}: [[{kind}]] {label}: expires {was[key].get('expires')} -> {now[key].get('expires')} (a longer waiver)")
            elif kind == "inert_connection_impl" and now[key].get("tokens") != was[key].get("tokens"):
                # S-RAW-0f: the pinned tokens ARE the exemption; another body under the same file and type is another impl of SimpleConnection
                findings.append(f"{name}: [[inert_connection_impl]] {label}: the pinned tokens of the impl changed (an `impl SimpleConnection` "
                                "with another body is not the one the owner accepted: it needs the owner)")
            elif kind == "db_crate_allow":
                # a crate added to an existing manifest's allowance is as new as a new entry
                shape(head_path, isinstance(now[key].get("crates"), list) and all(isinstance(c, str) for c in now[key]["crates"]),
                      "a [[db_crate_allow]] needs a 'crates' array of strings")
                shape(base_path, isinstance(was[key].get("crates"), list) and all(isinstance(c, str) for c in was[key]["crates"]),
                      "a [[db_crate_allow]] needs a 'crates' array of strings")
                for crate in sorted(set(now[key]["crates"]) - set(was[key]["crates"])):
                    findings.append(f"{name}: [[db_crate_allow]] {label} gains '{crate}' (a database crate the manifest may now name: it needs the owner)")
            elif kind == "db_dependents_allow":
                # S-RAW-0e: a package added to the closed list of the packages that may depend on a database package
                shape(head_path, isinstance(now[key].get("packages"), list) and all(isinstance(c, str) for c in now[key]["packages"]),
                      "a [[db_dependents_allow]] needs a 'packages' array of strings")
                shape(base_path, isinstance(was[key].get("packages"), list) and all(isinstance(c, str) for c in was[key]["packages"]),
                      "a [[db_dependents_allow]] needs a 'packages' array of strings")
                for package in sorted(set(now[key]["packages"]) - set(was[key]["packages"])):
                    findings.append(f"{name}: [[db_dependents_allow]] {label} gains '{package}' (a package that may now depend on a database "
                                    "package, a wrapper of a driver included: it needs the owner)")

    for kind, field in (("module", "glob"), ("crate", "name")):
        was, now = arch_keyed(base_path, base, kind, (field,)), arch_keyed(head_path, head, kind, (field,))
        for key in sorted(now):
            if key in was and was[key].get("layer") != now[key].get("layer"):
                findings.append(f"{name}: [[{kind}]] {key[0]} is mapped to layer '{now[key].get('layer')}' instead of '{was[key].get('layer')}'")
            elif kind == "crate" and key not in was:
                # S-RAW-0e (QA finding 7 of round 3): the crate map decides which crates are scanned and in which layer they sit; a new
                # crate (a workspace member, a path dependency) is a new place for code to live, so it needs the owner like a new edge
                findings.append(f"{name}: new [[crate]] {key[0]} (layer '{now[key].get('layer')}': a new crate of the map needs the owner)")
    return findings


def sql_paths(path, config):
    out = set()
    for kind in ("disallowed-methods", "disallowed-types", "disallowed-macros"):
        entries = config.get(kind, [])
        shape(path, isinstance(entries, list), f"'{kind}' must be an array")
        for entry in entries:
            shape(path, isinstance(entry, dict) and isinstance(entry.get("path"), str), f"a {kind} entry needs a string 'path'")
            out.add((kind, entry["path"]))
    return out


def check_sql_config(name, base_path, head_path):
    base, head = read_toml(base_path), read_toml(head_path)
    findings = [f"{name}: {kind} no longer disallows {path} (the compiler stops reporting it)"
                for kind, path in sorted(sql_paths(base_path, base) - sql_paths(head_path, head))]
    for key in sorted(set(head) - {"disallowed-methods", "disallowed-types", "disallowed-macros"}):
        findings.append(f"{name}: a new key '{key}' (a clippy setting that can change what the guard reports: it needs the owner)")
    return findings


def plain_lines(lines):
    return {line.split("#", 1)[0].strip() for line in lines or [] if line.split("#", 1)[0].strip()}


def check_sql_list(name, base_lines, head_lines):
    return [f"{name}: new entry '{line}' (a file the compiled-set check no longer looks at: it needs the owner)"
            for line in sorted(plain_lines(head_lines) - plain_lines(base_lines))]


def inventory_entries(path, lines):
    out = {}
    for number, raw in enumerate(lines or [], 1):
        text = raw.split("#", 1)[0].strip()
        if not text:
            continue
        parts = text.split(None, 2)
        if len(parts) != 3:
            die(f"baseline-guard: {path}:{number}: expected '<package> <fn> <listed|safe:..>', got: {text}")
        out[(parts[0], parts[1])] = parts[2]
    return out


def check_sql_inventory(name, base_path, base_lines, head_path, head_lines):
    base, head = inventory_entries(base_path, base_lines), inventory_entries(head_path, head_lines)
    findings = [f"{name}: {pkg} {fn} was `listed` and is `{head[(pkg, fn)]}` now (an entry point that the compiler reported is declared safe: it needs the owner)"
                for (pkg, fn), status in sorted(base.items()) if status == "listed" and (pkg, fn) in head and head[(pkg, fn)] != "listed"]
    # S-RAW-0e (QA finding 7): a NEW `safe:` line declares an entry point that takes text harmless without any gate reading the claim
    findings += [f"{name}: new `safe` entry {pkg} {fn} ({status[:60]}): an entry point of a SQL crate that takes text is declared harmless, "
                 "which no gate checks: it needs the owner"
                 for (pkg, fn), status in sorted(head.items()) if (pkg, fn) not in base and not status.startswith("listed")]
    return findings


def check_sql_library(name, base_lines, head_lines):
    """ci/baselines/sql-library.txt: the typed function library pinned BY BINDING (S-RAW-0e). A line that the base does not have is a binding
    that is new or changed (a change is a removed line and a new one): the PR guard needs the owner's label for it. A removed line is fine."""
    def entries(lines):
        return collections.Counter(line.strip() for line in lines or [] if line.strip() and not line.startswith("#"))
    new = entries(head_lines) - entries(base_lines)
    return [f"{name}: new or changed typed binding: {line[:190]} (a typed function the application may now call is the owner's decision: "
            "what the function does, not that it has a Rust signature)" for line in sorted(new.elements())]


def check_guard_paths(name, base_lines, head_lines):
    """The guard code itself (S-RAW-0e, QA finding 7 of round 3): scripts/ci/check-*, sql_lint.py, the arch checker, ci/sql-lint/**, the
    PR guard. baseline-guard.sh lists the ones that differ from the merge base; every one is a finding (the label accepts it)."""
    known = {line.strip() for line in base_lines or [] if line.strip()}
    return [f"{name}: the guard code {line} changed since the merge base (an edit of a guard can weaken it without any baseline moving: "
            "it needs the owner's review and the label)"
            for line in sorted({line.strip() for line in head_lines or [] if line.strip()} - known)]


def manifest_sections(path, lines, marker="### "):
    sections, current = {}, None
    for line in lines or []:
        if line.startswith(marker):
            current = line[len(marker):].strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def parse_embedded_toml(path, where, text):
    try:
        import tomllib
    except ImportError:
        die("baseline-guard: python3 >= 3.11 (tomllib) is needed to read Cargo manifests; refusing to skip the check")
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        die(f"baseline-guard: {path}: {where} cannot be parsed as TOML ({error})")


DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def manifest_dependencies(path, sections):
    """{(manifest, table, dependency): (source kind, package)} of every dependency table of every manifest."""
    out = {}

    def add(manifest, table, deps):
        shape(path, isinstance(deps, dict), f"{manifest}: [{table}] must be a table")
        for dep, spec in deps.items():
            if isinstance(spec, str):
                out[(manifest, table, dep)] = ("registry", dep)
            elif isinstance(spec, dict):
                kind = ("git" if "git" in spec else "path" if "path" in spec else "other-registry" if "registry" in spec
                        else "workspace" if spec.get("workspace") is True else "registry")
                out[(manifest, table, dep)] = (kind, str(spec.get("package", dep)))
            else:
                die(f"baseline-guard: {path}: {manifest}: [{table}] {dep} has a shape the guard does not know")

    for manifest, text in sections.items():
        doc = parse_embedded_toml(path, manifest, text)
        for table in DEPENDENCY_TABLES:
            add(manifest, table, doc.get(table, {}))
        add(manifest, "workspace.dependencies", doc.get("workspace", {}).get("dependencies", {}))
        for target, body in (doc.get("target", {}) or {}).items():
            for table in DEPENDENCY_TABLES:
                add(manifest, f"target.{target}.{table}", body.get(table, {}))
    return out


def check_cargo_manifests(name, base_path, base_lines, head_path, head_lines):
    """Every new dependency of a judged Cargo manifest, and a dependency whose source changed to git / path / another registry / a rename, needs
    the owner (S-RAW-0e, QA finding 3 of round 3: a neutral-name crate that wraps a driver is a dependency edge like any other)."""
    base = manifest_dependencies(base_path, manifest_sections(base_path, base_lines))
    head = manifest_dependencies(head_path, manifest_sections(head_path, head_lines))
    findings = []
    for (manifest, table, dep), (kind, package) in sorted(head.items()):
        was = base.get((manifest, table, dep))
        if was is None:
            what = {"git": "a GIT dependency", "path": "a path dependency", "other-registry": "a dependency from another registry"}.get(kind, "a new dependency")
            findings.append(f"{name}: {manifest} [{table}] gains {dep} ({what}{'' if package == dep else f', package {package}'}): the dependency "
                            "graph is what the raw-SQL guards judge, so a new edge needs the owner")
        elif was != (kind, package) and (kind != "workspace" or was[1] != package):
            findings.append(f"{name}: {manifest} [{table}] {dep} changed its source {was[0]}/{was[1]} -> {kind}/{package} (a git, path or renamed dependency needs the owner)")
    return findings


def lock_entries(path, sections):
    out = set()
    for lock, text in sections.items():
        doc = parse_embedded_toml(path, lock, text)
        packages = doc.get("package", [])
        shape(path, isinstance(packages, list), f"{lock}: [[package]] must be an array of tables")
        for pkg in packages:
            shape(path, isinstance(pkg, dict) and isinstance(pkg.get("name"), str), f"{lock}: a [[package]] without a name")
            out.add((lock, pkg["name"], str(pkg.get("version", "")), pkg.get("source", "path")))
    return out


def check_cargo_locks(name, base_path, base_lines, head_path, head_lines):
    """A Cargo.lock package that the base does not have and that does not come from crates.io: a git or private-registry source (`source =`
    lines) or a new path package. New crates.io packages are the normal result of a version bump and are not a finding."""
    base = lock_entries(base_path, manifest_sections(base_path, base_lines))
    head = lock_entries(head_path, manifest_sections(head_path, head_lines))
    return [f"{name}: {lock} has a new package {pkg} {version} from `{source}` (not crates.io: a git, private-registry or path source is code that no "
            "scan of this repository reads; it needs the owner)"
            for lock, pkg, version, source in sorted(head - base) if source != CRATES_IO]


def check_pairs(name, base, head, what):
    findings = []
    if what == "audit":
        for identity, crate in sorted(head - base):
            findings.append(f"{name}: new advisory {identity} {crate} (an accepted advisory needs the owner)")
    else:
        for crate in sorted(base - head):
            findings.append(f"{name}: banned crate {crate} removed (the policy: only with the owner's decision)")
    return findings


def parse_hashes(path, lines):
    """migration-hashes: `<file> <length> <hash>` -> {file: (length, hash)}."""
    entries = {}
    for number, line in enumerate(lines or [], 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if len(parts) != 3 or not parts[1].isdigit():
            die(f"baseline-guard: {path}:{number}: expected '<file> <length> <hash>', got: {text}")
        if parts[0] in entries:
            die(f"baseline-guard: {path}:{number}: duplicate entry for '{parts[0]}'")
        entries[parts[0]] = (parts[1], parts[2])
    return entries


def check_hashes(name, base, head):
    """Append-only: every released line stays as it was; a new file's line is free."""
    findings = []
    for file in sorted(base):
        if file not in head:
            findings.append(f"{name}: released migration file {file} is no longer listed (a released migration is never removed)")
        elif head[file] != base[file]:
            findings.append(f"{name}: released migration file {file} changed ({base[file][0]} bytes, {base[file][1]} -> {head[file][0]} bytes, {head[file][1]}): a released migration is never edited, a fix is a new migration")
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
    if not names - {ARCH_NAME, ARCH_CONFIG_NAME, SQL_CONFIG_NAME, SQL_INVENTORY_NAME, *SQL_LIST_NAMES, *HANDED_OVER, HASHES_NAME}:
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
        elif kind == "sql-library":
            if base_lines is None:
                notes.append(f"{name}: not on the base branch yet (the change that introduces it): nothing to compare with")
            else:
                findings += check_sql_library(name, base_lines, head_lines)
        elif kind == "guard-paths":
            findings += check_guard_paths(name, base_lines, head_lines)
        elif kind == "cargo-manifests":
            if base_lines is None:
                notes.append(f"{name}: not handed over for the base: nothing to compare with")
            else:
                findings += check_cargo_manifests(name, base_path, base_lines, head_path, head_lines)
        elif kind == "cargo-locks":
            if base_lines is None:
                notes.append(f"{name}: not handed over for the base: nothing to compare with")
            else:
                findings += check_cargo_locks(name, base_path, base_lines, head_path, head_lines)
        elif kind in ("sql-config", "sql-list", "sql-inventory"):
            if base_lines is None:
                notes.append(f"{name}: not on the base branch yet (the change that introduces it): nothing to compare with")
            elif kind == "sql-config":
                findings += check_sql_config(name, base_path, head_path)
            elif kind == "sql-list":
                findings += check_sql_list(name, base_lines, head_lines)
            else:
                findings += check_sql_inventory(name, base_path, base_lines, head_path, head_lines)
        elif kind == "arch-config":
            if base_lines is None:
                read_toml(head_path)  # the new file still has to parse
                notes.append(f"{name}: not on the base branch yet (the change that introduces it): nothing to compare with")
            else:
                findings += check_arch_config(name, base_path, head_path)
        elif kind == "migration-hashes":
            head_entries = parse_hashes(head_path, head_lines)
            if base_lines is None:
                notes.append(f"{name}: not on the base branch yet (the change that introduces it): nothing to compare with")
            else:
                findings += check_hashes(name, parse_hashes(base_path, base_lines), head_entries)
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
