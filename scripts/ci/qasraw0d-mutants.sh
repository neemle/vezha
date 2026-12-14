#!/usr/bin/env bash
# QA S-RAW-0d (round 3): my own mutants of the compiler-resolved raw-SQL guard, aimed at the exemption logic, the pin subtraction, the library
# lexer, the compiled-set check and the preconditions. Same engine as scripts/ci/test-check-sql-lint-mutants.sh (a mutated copy of the
# guard files, scripts/ci/test-check-sql-lint.sh run against it through SQL_LINT_TEST_ROOT: red = killed, green = SURVIVED).
#
#   qasraw0d-mutants.sh                      all
#   QA_MUTANTS="3 7" qasraw0d-mutants.sh     only these
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ids=() whats=() files=() olds=() news=()
add() { ids+=("$1") whats+=("$2") files+=("$3") olds+=("$4") news+=("$5"); }
G=scripts/ci/check-sql-lint.sh
P=scripts/ci/sql_lint.py
T=ci/sql-lint/clippy.toml

add 101 "the same site is counted once per (path, file) instead of once per (path, file, line): a second call on a line already pinned is not a site" $P \
  '            key = (name, file, line)
            if key in seen:' '            key = (name, file)
            if key in seen:'
add 102 "a macro expanded from ANY registry crate is read as diesel's own and ignored" $P \
  'DIESEL_MACRO_HOME = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\]diesel(_derives)?-\d[^/\\]*[/\\]")' \
  'DIESEL_MACRO_HOME = re.compile(r"[/\\]registry[/\\]src[/\\][^/\\]+[/\\][^/\\]+[/\\]")'
add 103 "a hit in a source outside the repository is skipped instead of stopping the run" $P \
  '            if absolute is not None and absolute.startswith("<external>"):' '            if False:'
add 104 "a library file path with .. segments is accepted" $P \
  'and all(p not in ("", ".", "..") for p in f.split("/"))' 'and True'
add 105 "the deny-list is applied to the whole name, not to the part after the schema qualifier" $P \
  '    last = name.rsplit(".", 1)[-1].lower()' '    last = name.lower()'
add 106 "an upper-case sql_name is accepted" $P \
  'SQL_NAME = re.compile(r"^[a-z_][a-z0-9_]*' 'SQL_NAME = re.compile(r"^[A-Za-z_][a-z0-9_]*'
add 107 "a second string literal of an operator macro is not judged" $P \
  '                    if strings == 1:' '                    if True:'
add 108 "a raw string ends at the first quote, whatever the hashes" $P \
  "                    end = text.find('\"' + hashes, j)" "                    end = text.find('\"', j)"
add 109 "a one-character literal is read as a lifetime start" $P \
  "                elif i + 2 < n and text[i + 2] == \"'\":" "                elif False:"
add 110 "CARGO_ENCODED_RUSTFLAGS is not refused in the environment" $P \
  '"CARGO_ENCODED_RUSTFLAGS", ' ''
add 111 "a report whose kind does not match its lint is accepted" $P \
  '            if m.group(1) != LINT_KIND[code]:' '            if False:'
add 112 "a report on clippy.toml itself is accepted" $P \
  '            if span["file_name"].replace("\\", "/").endswith("clippy.toml"):' '            if False:'
add 113 "a Rust file outside the workspace that a target compiles in is not a finding" $P \
  '        if f.endswith(".rs") and not f.startswith(workspace_rel.rstrip("/") + "/"):' '        if False:'
add 114 "a stale entry of uncompiled-allow.txt that IS compiled is tolerated" $P \
  '    for f in sorted(allowed_rs & compiled_rel):' '    for f in []:'
add 115 "a stale entry of compiled-data-allow.txt is tolerated" $P \
  '    for f in sorted(allowed_data - prod_rel):' '    for f in []:'
add 116 "an unneeded NOT_CANARIED entry is tolerated" $P \
  '    stale = sorted(set(NOT_CANARIED) - wanted)' '    stale = []'
add 117 "the unsafe_code path is not required from the canary" $P \
  '    wanted.add(UNSAFE_PATH)  #' '    pass  #'
add 118 "a path pinned as listed that no path of the config ends in is tolerated" $P \
  '            if status == "listed" and fn not in last_segments.get(crate, set()):' '            if False:'
add 119 "a lock with two versions of an inventoried crate is tolerated (only the first is read)" $P \
  '        if len(found_versions) != 1:' '        if False:'
add 120 "a path listed twice in the config is tolerated" $P \
  '        for path in {p for p in paths if paths.count(p) > 1}:' '        for path in []:'
add 121 "a compile error inside the run is not fatal" $P \
  '        if self.errors:' '        if False:'
add 122 "the exemption counts the exempt macro reports as sites too" $P \
  '                exempt[(name, where)] += 1
                continue' '                exempt[(name, where)] += 1'
add 123 "a library file listed twice is tolerated" $P \
  '        if f in seen:' '        if False:'
add 124 "an escaped space of a dep-info path is read as two paths" $P \
  '        for token in re.split(r"(?<!\\) ", rest):' '        for token in rest.split(" "):'
add 125 "a string in ANY attribute of a library file is accepted" $P \
  '                            if first not in ATTRIBUTE_WITH_TEXT:' '                            if False:'
add 126 "a macro invocation inside a typed declaration is accepted" $P \
  '                problem(line, f"macro `{value}!` inside {name}!")' '                pass'
add 127 "the dangerous-name check of the RUST fn name (no sql_name) is skipped" $P \
  '                if dangerous_name(fname, dangerous):' '                if False:'
add 128 "the build-finished flag is read from any message (a cut stream with a stale flag passes)" $P \
  '                elif reason == "build-finished":
                    self.finished = obj.get("success")' '                elif reason == "build-finished":
                    self.finished = True'
add 129 "a missing source in the registry is skipped instead of stopping" $P \
  '        if directory is None:
            die(' '        if directory is None:
            continue
            die('
add 130 "a canary report in a non-canary file counts as reported" $P \
  '            if os.path.basename(file) == CANARY_FILE:' '            if True:'

subst() { # subst <file> <old> <new>: replace the first occurrence; the target gone is an error
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, encoding="utf-8").read()
if old not in text:
    sys.exit(f"mutant target not found in {path}: {old[:80]!r}")
open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))
PY
}

mutant_root() {
  local d=$1
  mkdir -p "$d/scripts/ci" "$d/ci/baselines" "$d/rust-backend/.cargo"
  for f in check-sql-lint.sh sql_lint.py baseline.py baseline_guard.py; do cp "$root/scripts/ci/$f" "$d/scripts/ci/"; done
  cp -R "$root/ci/sql-lint" "$d/ci/sql-lint"
  cp "$root/ci/baselines/sql-lint.txt" "$root/ci/baselines/sql-macros.txt" "$root/ci/baselines/sql-library.txt" "$d/ci/baselines/"
  cp "$root/rust-backend/Cargo.lock" "$d/rust-backend/Cargo.lock"
  cp "$root/rust-backend/.cargo/config.toml" "$d/rust-backend/.cargo/config.toml"
  mkdir -p "$d/ci/arch" "$d/rust-backend/crates/vezha-adapter-postgres/src"
  cp "$root/ci/arch/architecture.toml" "$d/ci/arch/architecture.toml"
  for f in functions.rs catalog.rs tx.rs channels.rs; do cp "$root/rust-backend/crates/vezha-adapter-postgres/src/$f" "$d/rust-backend/crates/vezha-adapter-postgres/src/$f"; done
}

mutant_root "$work/dry"
for i in "${!ids[@]}"; do subst "$work/dry/${files[$i]}" "${olds[$i]}" "${olds[$i]}"; done

echo "qasraw0d-mutants: control run (the unmutated copy)"
if ! SQL_LINT_TEST_ROOT="$work/dry" bash "$root/scripts/ci/test-check-sql-lint.sh" >"$work/control.log" 2>&1; then
  tail -n 20 "$work/control.log" >&2
  echo "qasraw0d-mutants: the self-test is red on the UNMUTATED copy" >&2
  exit 2
fi
echo "control: self-test green"

survivors=()
killed=0
for i in "${!ids[@]}"; do
  case " ${QA_MUTANTS:-${ids[$i]}} " in *" ${ids[$i]} "*) ;; *) continue ;; esac
  m="$work/m${ids[$i]}"
  mutant_root "$m"
  subst "$m/${files[$i]}" "${olds[$i]}" "${news[$i]}"
  rc=0
  SQL_LINT_TEST_ROOT="$m" bash "$root/scripts/ci/test-check-sql-lint.sh" >"$work/m${ids[$i]}.log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    survivors+=("${ids[$i]}")
    echo "SURVIVED mutant ${ids[$i]}: ${whats[$i]}"
  else
    killed=$((killed + 1))
    first=$(grep -m1 -E '^FAIL' "$work/m${ids[$i]}.log" | cut -c1-150 || true)
    echo "killed   mutant ${ids[$i]}: ${whats[$i]} <- ${first:-exit $rc without a FAIL line}"
  fi
done
echo "qasraw0d-mutants: $killed killed, ${#survivors[@]} survived"
[ "${#survivors[@]}" -eq 0 ] || { echo "qasraw0d-mutants: SURVIVORS: ${survivors[*]}" >&2; exit 1; }
echo "qasraw0d-mutants: OK"
