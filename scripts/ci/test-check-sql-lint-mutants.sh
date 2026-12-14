#!/usr/bin/env bash
# Mutation check of the compiler-resolved raw-SQL guard (VEZHA-29 S-RAW-0c; rulebook 803.9: a guard is proven by breaking it).
#
#   test-check-sql-lint-mutants.sh                       all mutants
#   SQL_LINT_MUTANTS="3 14" test-check-sql-lint-mutants.sh   only these
#
# Each mutant is a copy of scripts/ci/check-sql-lint.sh, scripts/ci/sql_lint.py or ci/sql-lint/clippy.toml with ONE change that
# weakens the guard (the force-warn run removed, a path deleted from the config, the pin widened, the empty output read as a pass, the
# metadata / compiled-set / inventory check skipped ...). scripts/ci/test-check-sql-lint.sh is run against the mutated copy
# (SQL_LINT_TEST_ROOT) and must turn red. A mutant that leaves it green SURVIVED: it is listed and the script exits 1. The mutant
# whose target text is gone (the guard was refactored) is an error, never a silent no-op. The first failing check of each killed
# mutant is printed, so each mutant is "killed by a named test".
#
# The mutants of the SCAN half (tools/arch-check: the resolved-graph check, the exported-macro rule, the dead-place refusal, the
# git ls-files failure ...) are 193 to 211 of scripts/ci/test-arch-gate-mutants.sh.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ids=() whats=() files=() olds=() news=()
add() { # add <id> <what is broken> <file> <old text> <new text>
  ids+=("$1") whats+=("$2") files+=("$3") olds+=("$4") news+=("$5")
}
G=scripts/ci/check-sql-lint.sh
P=scripts/ci/sql_lint.py
T=ci/sql-lint/clippy.toml

add 1 "the --force-warn of disallowed_methods is dropped (an allow in the source lowers the level again)" $G \
  "FLAGS=(-A clippy::all --force-warn clippy::disallowed_methods " "FLAGS=(-A clippy::all "
add 2 "the --force-warn of unsafe_code is dropped (an extern block or a foreign call passes)" $G \
  " --force-warn unsafe_code)" ")"
add 3 "the canary check is skipped (a path that clippy no longer reports is not noticed)" $G \
  'lint canary "$conf/clippy.toml"' ': lint canary "$conf/clippy.toml"'
add 4 "the production run is not compared with the pin (the allow-list is widened to everything)" $G \
  'python3 -I "$root/scripts/ci/baseline.py" compare-counted' ': python3 -I "$root/scripts/ci/baseline.py" compare-counted'
add 5 "the no-slack check of the pin is skipped (a call that is gone leaves room for a later one)" $G \
  'python3 -I "$root/scripts/ci/baseline_guard.py" no-slack' ': python3 -I "$root/scripts/ci/baseline_guard.py" no-slack'
add 6 "the compiled-set check is skipped (a file the compiler never reads is not noticed)" $G \
  'lint compiled "$root"' ': lint compiled "$root"'
add 7 "the inventory of the SQL crates is skipped (a version bump may add an entry point unseen)" $G \
  'lint inventory "$ws/Cargo.lock"' ': lint inventory "$ws/Cargo.lock"'
add 8 "the cargo configuration check is skipped (a rustflags cap or a CLIPPY_CONF_DIR override hides the lint)" $G \
  'lint cargo-config "$root"' ': lint cargo-config "$root"'
add 9 "the config is not required to be the required lists (a path may be removed from clippy.toml)" $G \
  'lint check-config "$conf/clippy.toml"' ': lint check-config "$conf/clippy.toml"'
add 10 "the production run covers --lib only (the binary crates are not linted)" $G \
  'run_clippy "$work/prod.json" --workspace --lib --bins' 'run_clippy "$work/prod.json" --workspace --lib'
add 11 "clippy reads the configuration of the ordinary gate instead of ci/sql-lint" $G \
  'export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR="$conf"' 'export CARGO_TERM_COLOR=never CLIPPY_CONF_DIR="$root/rust-backend"'
add 12 "a failing cargo fetch is ignored (the inventory then reads whatever is there)" $G \
  '|| fail "cargo fetch --locked failed in $ws: the pinned sources cannot be read, so the inventory cannot be checked"' '|| true'
add 13 "--locked is dropped from the clippy runs" $G \
  'cargo clippy --locked "$@"' 'cargo clippy "$@"'
add 14 "an unfinished or cut cargo stream is read as a pass (an EMPTY output is OK)" $P \
  'if self.finished is not True:' 'if False:'
add 15 "a run that compiled nothing is a pass" $P \
  'if not self.artifacts:' 'if False:'
add 16 "a line that is not JSON is skipped" $P \
  'die(f"{path}:{number}: not JSON (the output of cargo changed or the run was cut): {line[:120]}")' 'continue'
add 17 "a disallowed-* report that is not a use of an item (a config problem) is skipped" $P \
  'if not m or not primaries:' 'if False:'
add 18 "every expansion is read as diesel's own (a raw call inside a macro of the repository is ignored)" $P \
  'if inner and DIESEL_MACRO_HOME.search(inner[0]):' 'if inner:'
add 19 "the same site reported by two builds is counted twice" $P \
  '            if key in seen:
                continue
            seen.add(key)
            if inner and' '            seen.add(key)
            if inner and'
add 20 "a path the canary did not report is not a failure" $P \
  '    if missing:
        fail([f"the canary run did not report' '    if False:
        fail([f"the canary run did not report'
add 21 "allow-invalid = true is not required on an entry" $P \
  'if entry.get("allow-invalid") is not True:' 'if False:'
add 22 "a clippy setting the guard does not know is accepted in the config" $P \
  '    if extra:
        problems.append(f"keys that the guard does not know' '    if False:
        problems.append(f"keys that the guard does not know'
add 23 "the dep-info need not list ci/sql-lint/clippy.toml (clippy may not have read the configuration)" $P \
  'if config_rel not in prod_rel:' 'if False:'
add 24 "a non-.rs file compiled into production need not be named in the data allow-list" $P \
  '        if f not in allowed_data:' '        if False:'
add 25 "a tracked .rs file that no target compiles is not a finding" $P \
  '        if f not in allowed_rs:' '        if False:'
add 26 "a new entry point in a pinned source is not noticed (the inventory ignores what the source adds)" $P \
  'for fn in sorted(found - known):' 'for fn in sorted(set()):'
add 27 "an environment variable that can lower the lint (RUSTFLAGS ...) is not refused" $P \
  '        if os.environ.get(var):' '        if False:'
add 28 "a .cargo/config entry that can lower the lint is not refused" $P \
  '                    if SWALLOW.search(stripped):' '                    if False:'
add 29 "the unsafe_code reports are not read (an extern block or a foreign call is invisible)" $P \
  '            if code == "unsafe_code":' '            if False:'
add 30 "a path of the required methods is dropped from clippy.toml (mutated config, the required list untouched)" $T \
  '    { path = "tokio_postgres::Client::query_one_scalar", allow-invalid = true,' '    { path = "tokio_postgres::Client::query_one_scalar_x", allow-invalid = true,'
add 31 "the diesel type SqlQuery is dropped from the disallowed types" $T \
  '{ path = "diesel::query_builder::SqlQuery", ' '{ path = "diesel::query_builder::SqlQueryX", '

# S-RAW-0d: the typed function library (settings.sql_library_files of ci/arch/architecture.toml). The mutants of the PR guard that
# refuses a new library entry and of the whitelist are 170 and 212 of scripts/ci/test-arch-gate-mutants.sh; those of the scan side
# (the library flag, the declarations-only rules) are 213 and later.
A=ci/arch/architecture.toml
add 32 "the declarations-only check of the library files is skipped (a function, a literal, a QueryFragment in a library file passes)" $P \
  '        for p in library_problems(source, operators, dangerous):' '        for p in []:'
add 33 "the typed-binding exemption applies to every file, not only the library files" $P \
  'and name in REQUIRED_MACROS and where in library:' 'and name in REQUIRED_MACROS and True:'
add 34 "the exemption applies to every report of a library file, not only to the typed-binding macros" $P \
  'if kind == "macro" and name in REQUIRED_MACROS and where in library:' 'if where in library:'
add 35 "the exemption list is not read from the arch map (the sites are counted as before)" $P \
  'library = set(library_files(root, argv[2]))' 'library = set()'
add 36 "a library file that does not exist is accepted" $P \
  '        if not os.path.isfile(path):' '        if False:'
add 37 "a library file that sql_binding_globs does not name is accepted" $P \
  '        if f not in bindings:' '        if False:'
add 38 "a library file that git does not track is accepted" $P \
  '        if tracked.returncode != 0:' '        if False:'
add 39 "a free function with a body in a library file is accepted" $P \
  '            if word == "fn":' '            if False:'
add 40 "a string literal outside the typed declarations of a library file is accepted" $P \
  'problem(line, "a string literal outside the typed declarations (the file holds declarations only)")' 'pass'
add 41 "an impl QueryFragment in a library file is accepted" $P \
  '            elif word == "impl" and "QueryFragment" in' '            elif word == "impl" and False and "QueryFragment" in'
add 42 "a macro other than the typed declarations (format!, include_str!) in a library file is accepted" $P \
  '                problem(line, f"macro `{value}!` (the typed library invokes the typed-declaration macros and no other)")' '                pass'
add 43 "the operator whitelist is not applied to the operator texts of a library file" $P \
  '            if inner not in operator_tokens:' '            if False:'
add 44 "the shape of a sql_name of a library file is not checked" $P \
  '            if not SQL_NAME.match(value):' '            if False:'
add 45 "the dangerous-function deny-list is not applied to a sql_name of a library file" $P \
  '            elif dangerous_name(value, dangerous):' '            elif False:'
add 46 "a failing library check does not stop the run (the exemption stays, the pin is not consulted for the bindings)" $P \
  '    if problems:
        fail([f"the typed function library check failed' '    if False:
        fail([f"the typed function library check failed'
add 47 "an unsafe block in a method body of a library file is accepted" $P \
  '            elif kind == "id" and value == "unsafe":
                problem(line, "`unsafe`")
            elif kind == "id" and index + 2 < hi' '            elif kind == "id" and value == "unsafe_x":
                problem(line, "`unsafe`")
            elif kind == "id" and index + 2 < hi'
add 48 "the library list is widened to a binding module that holds real code (tx.rs)" $A \
  'sql_library_files = [
' 'sql_library_files = [
  "rust-backend/crates/vezha-adapter-postgres/src/tx.rs",
'
add 49 "a nested function item in a method body of a library file is accepted" $P \
  '            if any(opener < index < closer for opener, closer in bodies):' '            if False:'
add 50 "a mod in a library file is accepted" $P \
  '            elif word == "mod":' '            elif word == "mod_x":'
add 51 "the reader of the library files takes the escaped quote of a character literal for its end (a good file is refused)" $P \
  '                    j = i + 3  #' '                    j = i + 2  #'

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

mutant_root() { # mutant_root DIR: a copy of the files the self-test builds its tree from
  local d=$1
  mkdir -p "$d/scripts/ci" "$d/ci/baselines" "$d/rust-backend/.cargo"
  for f in check-sql-lint.sh sql_lint.py baseline.py baseline_guard.py; do cp "$root/scripts/ci/$f" "$d/scripts/ci/"; done
  cp -R "$root/ci/sql-lint" "$d/ci/sql-lint"
  cp "$root/ci/baselines/sql-lint.txt" "$d/ci/baselines/"
  cp "$root/rust-backend/Cargo.lock" "$d/rust-backend/Cargo.lock"
  cp "$root/rust-backend/.cargo/config.toml" "$d/rust-backend/.cargo/config.toml"
  # S-RAW-0d: the arch map (settings.sql_library_files) and the files the self-test copies into its tree from the root
  mkdir -p "$d/ci/arch" "$d/rust-backend/crates/vezha-adapter-postgres/src"
  cp "$root/ci/arch/architecture.toml" "$d/ci/arch/architecture.toml"
  for f in functions.rs catalog.rs tx.rs channels.rs; do cp "$root/rust-backend/crates/vezha-adapter-postgres/src/$f" "$d/rust-backend/crates/vezha-adapter-postgres/src/$f"; done
}

# dry pass: every target text must exist (a stale mutant is an error before anything runs)
mutant_root "$work/dry"
for i in "${!ids[@]}"; do
  subst "$work/dry/${files[$i]}" "${olds[$i]}" "${olds[$i]}"
done

echo "test-check-sql-lint-mutants: control run (the unmutated copy)"
if ! SQL_LINT_TEST_ROOT="$work/dry" bash "$root/scripts/ci/test-check-sql-lint.sh" >"$work/control.log" 2>&1; then
  tail -n 20 "$work/control.log" >&2
  echo "test-check-sql-lint-mutants: the self-test is red on the UNMUTATED copy" >&2
  exit 2
fi
echo "control: self-test green"

survivors=()
killed=0
for i in "${!ids[@]}"; do
  case " ${SQL_LINT_MUTANTS:-${ids[$i]}} " in *" ${ids[$i]} "*) ;; *) continue ;; esac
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
    first=$(grep -m1 -E '^FAIL' "$work/m${ids[$i]}.log" | cut -c1-170 || true)
    echo "killed   mutant ${ids[$i]}: ${whats[$i]} <- ${first:-exit $rc without a FAIL line (the script itself stopped)}"
  fi
done
echo "test-check-sql-lint-mutants: $killed killed, ${#survivors[@]} survived"
[ "${#survivors[@]}" -eq 0 ] || { echo "test-check-sql-lint-mutants: SURVIVORS: ${survivors[*]}" >&2; exit 1; }
echo "test-check-sql-lint-mutants: OK"
