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
  'run_clippy "$work/prod-$rname.json" $rargs --workspace --lib --bins' 'run_clippy "$work/prod-$rname.json" $rargs --workspace --lib'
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
  'if inner and DIESEL_MACRO_HOME.search(inner[0]) and okey in DIESEL_OUTER_ALLOW:' 'if inner:'
add 19 "the same site reported by two builds is counted twice" $P \
  '            if key in seen:
                continue
            seen.add(key)
            okey = outer_key(outer)' '            seen.add(key)
            okey = outer_key(outer)'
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
  'and name in LIBRARY_EXEMPT_MACROS and where in library:' 'and name in LIBRARY_EXEMPT_MACROS and True:'
add 34 "the exemption applies to every report of a library file, not only to the typed-binding macros" $P \
  'if kind == "macro" and name in LIBRARY_EXEMPT_MACROS and where in library:' 'if where in library:'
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
  'if "for" in names and names & qf_names:' 'if False:'
add 42 "a macro other than the typed declarations (format!, include_str!) in a library file is accepted" $P \
  '                problem(line, f"macro `{value}!` (the typed library invokes the typed-declaration macros and no other)")' '                pass'
add 43 "the operator whitelist is not applied to the operator texts of a library file" $P \
  '            if inner not in operator_tokens:' '            if False:'
add 44 "the shape of a sql_name of a library file is not checked" $P \
  '            if not SQL_NAME.fullmatch(value):' '            if False:'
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

# ---------------------------------------------------------------------------------------------------------------------------------
# S-RAW-0d QA, round 3 (scripts/ci/qasraw0d-mutants.sh, folded in): 30 mutants aimed at the pin subtraction, the exemption, the library lexer,
# the compiled-set check and the preconditions. 17 of them SURVIVED the self-test of S-RAW-0d; each is now killed by a case of it (S-RAW-0e).
add 101 "the same site is counted once per (path, file) instead of once per (path, file, line): a second call on a line already pinned is not a site" $P \
  '            key = (name, file, line, outer[2:] if outer else None)
            if key in seen:' '            key = (name, file, outer[2:] if outer else None)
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
  'SQL_NAME = re.compile(r"[a-z_][a-z0-9_]*' 'SQL_NAME = re.compile(r"[A-Za-z_][a-z0-9_]*'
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


# ---------------------------------------------------------------------------------------------------------------------------------
# VEZHA-29 S-RAW-0e: the mutants of the new parts of the guard (the production configurations, the allow-list of the ignored diesel macros and
# its pin, the library pin by binding name, the reader of the library files, the C toolchains of the musl runs)
add 131 "the release run of the production configurations is dropped (cfg(not(debug_assertions)) code is never compiled)" $G \
  '  "release-gnu|--release"
' ''
add 132 "the dev musl x86_64 run is dropped" $G \
  '  "dev-musl-x86_64|--target x86_64-unknown-linux-musl"
' ''
add 133 "the release musl aarch64 run is dropped (the production target of the arm64 image)" $G \
  '  "release-musl-aarch64|--release --target aarch64-unknown-linux-musl"
' ''
add 134 "the release musl x86_64 run loses its --release (it is the dev run again)" $G \
  '"release-musl-x86_64|--release --target x86_64-unknown-linux-musl"' '"release-musl-x86_64|--target x86_64-unknown-linux-musl"'
add 135 "the typed bindings are not compared with the library pin (a new binding passes)" $G \
  '  lint library "$root" "$arch_map" "$library_pin"
fi' '  lint library "$root" "$arch_map"
fi'
add 136 "the invocations of the ignored diesel macros are not compared with their pin" $G \
  '  python3 -I "$root/scripts/ci/baseline.py" compare-counted "$macros_pin" "$work/macros.txt" "check-sql-lint (ignored diesel macros)" "$hint"
' '  true
'
add 137 "the no-slack check of the pin of the ignored macros is skipped" $G \
  '    python3 -I "$root/scripts/ci/baseline_guard.py" no-slack "$macros_pin" "$work/macros.txt" "check-sql-lint (ignored diesel macros)" "$hint"' '    true'
add 138 "the C compiler of the musl x86_64 build scripts is not set" $G \
  'export CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-musl-gcc}' ':'
add 139 "the C compiler of the aarch64 build scripts is the host compiler" $G \
  'export CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-aarch64-linux-gnu-gcc}' 'export CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-gcc}'
add 140 "a missing std of a musl target is tolerated" $G \
  '|| fail "the std of $target is not installed' '|| : "the std of $target is not installed'
add 141 "only the first production run is read for the sites (the others are run and ignored)" $G \
  'lint sites "$root" "$ws" "$arch_map" "$work/macros.txt" "${prod_jsons[@]}"' 'lint sites "$root" "$ws" "$arch_map" "$work/macros.txt" "${prod_jsons[0]}"'
add 142 "only the first production run is read for the compiled-in data files" $G \
  '"$(IFS=:; echo "${prod_jsons[*]}")" "$work/all.json" ci/sql-lint/clippy.toml' '"${prod_jsons[0]}" "$work/all.json" ci/sql-lint/clippy.toml'
add 143 "--refresh does not rewrite the library pin" $G \
  '  lint library "$root" "$arch_map" "$library_pin" --write' '  true'
add 144 "a failing cross run is read as a pass (cargo exits non-zero and the run is skipped)" $G \
  '    fail "cargo clippy $* did not finish' '    : "cargo clippy $* did not finish'
add 146 "ANY diesel-defined outermost macro is ignored (the hidden __diesel_infix_operator! included)" $P \
  'DIESEL_MACRO_HOME.search(inner[0]) and okey in DIESEL_OUTER_ALLOW:' 'DIESEL_MACRO_HOME.search(inner[0]) and okey is not None:'
add 147 "the code that produced the hit need not be defined in diesel when the outermost macro is on the list" $P \
  'if inner and DIESEL_MACRO_HOME.search(inner[0]) and okey in DIESEL_OUTER_ALLOW:' 'if inner and okey in DIESEL_OUTER_ALLOW:'
add 148 "the dedup of a site ignores the invocation (five calls of a macro with one raw call are one site)" $P \
  'key = (name, file, line, outer[2:] if outer else None)' 'key = (name, file, line)'
add 149 "the invocations of an allowed macro are counted as one per file" $P \
  '.add(outer[3])' '.add(0)'
add 150 "the exemption of the library files covers every REQUIRED macro (the hidden ones too)" $P \
  'if kind == "macro" and name in LIBRARY_EXEMPT_MACROS and where in library:' 'if kind == "macro" and name in REQUIRED_MACROS and where in library:'
add 151 "the pin by name reads the library files only (tx.rs and channels.rs are left out)" $P \
  'globs = settings.get("sql_binding_globs", [])' 'globs = settings.get("sql_library_files", [])'
add 152 "a binding that is declared but not pinned is tolerated" $P \
  'extra = collections.Counter(actual) - collections.Counter(pinned)' 'extra = collections.Counter()'
add 153 "a binding that is pinned but not declared is tolerated" $P \
  'lost = collections.Counter(pinned) - collections.Counter(actual)' 'lost = collections.Counter()'
add 154 "the SQL name is matched as a prefix (a trailing line feed or a tail is accepted)" $P \
  'if not SQL_NAME.fullmatch(value):' 'if not SQL_NAME.match(value):'
add 155 "an alias of QueryFragment is not a name of it" $P \
  '            qf_names.add(toks[number + 2][1])' '            pass'
add 156 "a function in a const block or a type-position block is accepted" $P \
  '            if not ok:
                problem(line, f"a function item' '            if False:
                problem(line, f"a function item'
add 157 "a macro_rules! below the top level is accepted" $P \
  'if value == "macro_rules" and index + 1 < len(toks) and toks[index + 1][1] == "!":' 'if False:'
add 158 "an impl of an ALIASED QueryFragment (use .. as QF) is not recognised by the pass over every impl" $P \
  'if "for" in names and names & qf_names:' 'if "for" in names and "QueryFragment" in names:'
add 159 "a hidden macro of clippy.toml that diesel no longer defines is tolerated" $P \
  '                if macro not in defined:' '                if False:'
add 160 "table! is no longer on the list of the macros whose expansion is ignored" $P \
  '    "diesel_derives::table_proc",  #' '    "diesel_derives::nothing",  #'
add 161 "the outermost expansion is read from the first level instead of the last" $P \
  '        if not nxt or guard > 200:' '        if True:'
# S-RAW-12c: the readers that drop the stream (get_result and its kin) are a class of the config, the canary and the pin like any other
add 162 "S-RAW-12c: the config lists a typo of diesel_async's get_result (the compiler stops reporting the reader that hides a late COMMIT error)" $T \
  'path = "diesel_async::RunQueryDsl::get_result"' 'path = "diesel_async::RunQueryDsl::get_resul"'
add 163 "S-RAW-12c: get_result is not a required path of the script (the three copies of the list stop being equal)" $P \
  'diesel_async::RunQueryDsl::get_result diesel_async::RunQueryDsl::load_stream' 'diesel_async::RunQueryDsl::load_stream'
add 164 "S-RAW-12c: the adapter canary no longer uses diesel_async's get_result (a path that no longer resolves would go unnoticed)" ci/sql-lint/canary-adapter.rs.in \
  '    let _ = diesel_async::RunQueryDsl::get_result::<bool>(diesel::select(true.into_sql::<Bool>()), c);
' ''
add 165 "S-RAW-12c: the adapter canary uses a neighbour of the blocking get_result instead of it" ci/sql-lint/canary-adapter.rs.in \
  '    let _ = diesel::RunQueryDsl::get_result::<bool>(' '    let _ = diesel::RunQueryDsl::get_result_of_nothing::<bool>('
add 166 "S-RAW-12c: the pin holds a get_result site (the zero of the class is no longer pinned)" ci/baselines/sql-lint.txt \
  '1 rustc::unsafe_code rust-backend/crates/mock-agent/build.rs' '1 diesel_async::RunQueryDsl::get_result rust-backend/crates/vezha-adapter-postgres/src/mcp_store.rs
1 rustc::unsafe_code rust-backend/crates/mock-agent/build.rs'
# S-RAW-12d: LoadQuery::internal_load (QF-1 of the S-RAW-12c QA), and the evasion corpus
add 167 "S-RAW-12d: the config lists a typo of diesel_async's LoadQuery::internal_load (the method that every reader calls goes unreported: the hole of QF-1)" $T \
  'path = "diesel_async::methods::LoadQuery::internal_load"' 'path = "diesel_async::methods::LoadQuery::internal_loa"'
add 168 "S-RAW-12d: the config lists a typo of the blocking LoadQuery::internal_load" $T \
  'path = "diesel::query_dsl::LoadQuery::internal_load"' 'path = "diesel::query_dsl::LoadQuery::internal_loa"'
add 169 "S-RAW-12d: the async internal_load is not a required path of the script (the three copies of the list stop being equal)" $P \
  'diesel_async::methods::LoadQuery::internal_load diesel::query_dsl::LoadQuery::internal_load' 'diesel::query_dsl::LoadQuery::internal_load'
add 170 "S-RAW-12d: the adapter canary no longer uses the async internal_load (a path that no longer resolves would go unnoticed)" ci/sql-lint/canary-adapter.rs.in \
  "    let _ = <_ as diesel_async::methods::LoadQuery<'_, AsyncPgConnection, bool>>::internal_load(diesel::select(true.into_sql::<Bool>()), c);
" ''
add 171 "S-RAW-12d: the adapter canary uses a neighbour of the blocking internal_load instead of it" ci/sql-lint/canary-adapter.rs.in \
  "<_ as diesel::query_dsl::LoadQuery<'_, C, bool>>::internal_load(" "<_ as diesel::query_dsl::LoadQuery<'_, C, bool>>::internal_loa("
add 172 "S-RAW-12d: the corpus check is skipped (a shape that the compiler no longer reports is not noticed)" $G \
  'lint corpus "$conf/corpus.txt"' ': lint corpus "$conf/corpus.txt"'
add 173 "S-RAW-12d: the corpus is not compiled with the adapter canary" $G \
  '--test zz_sql_lint_canary --test zz_sql_lint_corpus' '--test zz_sql_lint_canary'
add 174 "S-RAW-12d: the corpus file is not removed when the script ends (a failed run leaves it behind)" $G \
  'rm -f "$canary_backend" "$canary_adapter" "$corpus_adapter"
  for d in' 'rm -f "$canary_backend" "$canary_adapter"
  for d in'
add 175 "S-RAW-12d: a corpus file that exists before the run is not refused" $G \
  'for f in "$canary_backend" "$canary_adapter" "$corpus_adapter"; do' 'for f in "$canary_backend" "$canary_adapter"; do'
add 176 "S-RAW-12d: a shape that NEITHER layer catches is accepted in the table" $P \
  'if kind in ("none", "cfg", "test") and text == "quiet":' 'if False:'
add 177 "S-RAW-12d: a corpus shape that must be quiet (a control) may be reported" $P \
  '        if got != want:' '        if want and got != want:'
add 178 "S-RAW-12d: a report outside every block of the corpus is ignored" $P \
  'problems.append(f"{file}:{line}: a report of {name} outside every block of the corpus")' 'pass'
add 179 "S-RAW-12d: a block of the corpus source without a row in the table is accepted" $P \
  '        if shape not in table:
            problems.append(f"{shape}: a block of the corpus source has no row in the table")' '        if False:
            problems.append(f"{shape}: a block of the corpus source has no row in the table")'
add 180 "S-RAW-12d: a row of the table without a block in the corpus source is accepted" $P \
  '        if kind != "manual" and shape not in marked:' '        if False:'
add 181 "S-RAW-12e QF-5: a control block that holds a reader word is accepted (a trap recorded as a control passes)" $P \
  '        if text == "control":
            held = corpus_has_word(block)' '        if text == "control":
            held = None'
add 182 "S-RAW-12e QF-5: a control block may hold a reader word in a comment (the strict reading is off)" $P \
  '            held = corpus_has_word(block)
            if held:' '            held = corpus_has_word(corpus_code(block))
            if held:'
add 183 "S-RAW-12e QF-5: the table may say named for a block that holds no reader word" $P \
  'if text == "named" and not held:' 'if False:'
add 184 "S-RAW-12e QF-5: the table may say quiet for a block that holds a reader word" $P \
  'if text == "quiet" and held:' 'if False:'
add 185 "S-RAW-12e QF-5: a test: shape recorded as quiet in the text layer is not a hole" $P \
  'if kind in ("none", "cfg", "test") and text == "quiet":' 'if kind in ("none", "cfg") and text == "quiet":'
add 186 "S-RAW-12e QF-5: the proof script of a manual: row need not exist" $P \
  'problems.append(f"{shape}: the proof {proof} of this `manual:` row does not exist")' 'pass'
add 187 "S-RAW-12e QF-5: the proof script of a manual: row need not name the shape" $P \
  'if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(shape)}(?![A-Za-z0-9_])", proof_text):' 'if False:'
add 188 "S-RAW-12e QF-5: the proof of a manual: row may be any file (not a script of the guarded family test-get-result-*)" $P \
  'if not CORPUS_PROOF.match(proof):' 'if False:'
add 189 "S-RAW-12e: the corpus words of sql_lint.py drop LoadConnection (they stop being the words of the text scan)" $P \
  '"AsyncConnectionCore", "LoadConnection")' '"AsyncConnectionCore")'
add 190 "S-RAW-12e: a reader word is found inside a longer identifier (get_results holds get_result)" $P \
  'rf"(?<![A-Za-z0-9_]){w}(?![A-Za-z0-9_])"' 'rf"{w}"'
add 201 "S-RAW-12d QA 201: the NEITHER rule reads the none kind only (a cfg: row recorded as quiet passes)" $P \
  'if kind in ("none", "cfg", "test") and text == "quiet":' 'if kind in ("none",) and text == "quiet":'
add 202 "S-RAW-12d QA 202: a marker twice in the corpus source is accepted" $P \
  'for shape in sorted({m for m in marked if marked.count(m) > 1}):' 'for shape in []:'
add 203 "S-RAW-12d QA 203: a manual: row for a shape that HAS a block is accepted" $P \
  '        if kind == "manual" and shape in marked:' '        if False:'
add 204 "S-RAW-12d QA 204: the corpus basename filter is off (a report from another file counts)" $P \
  'if os.path.basename(file) != CORPUS_FILE or name not in READER_CLASS:' 'if name not in READER_CLASS:'
add 205 "S-RAW-12d QA 205: any word is accepted in the text column" $P \
  'if text not in ("named", "quiet", "control"):' 'if False:'
add 206 "S-RAW-12d QA 206: only the non-emptiness of a block's report is compared" $P \
  '        if got != want:' '        if bool(got) != bool(want):'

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
  for f in check-sql-lint.sh sql_lint.py baseline.py baseline_guard.py test-get-result-scan-mutants.sh test-get-result-external-macros.sh; do cp "$root/scripts/ci/$f" "$d/scripts/ci/"; done
  # S-RAW-12e: the self-test compares the words of sql_lint.py with the READERS of the text scan, which it reads from the root
  mkdir -p "$d/rust-backend/crates/vezha-adapter-postgres/tests"
  cp "$root/rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs" "$d/rust-backend/crates/vezha-adapter-postgres/tests/"
  cp -R "$root/ci/sql-lint" "$d/ci/sql-lint"
  cp "$root/ci/baselines/sql-lint.txt" "$root/ci/baselines/sql-macros.txt" "$root/ci/baselines/sql-library.txt" "$d/ci/baselines/"
  cp "$root/rust-backend/Cargo.lock" "$d/rust-backend/Cargo.lock"
  cp "$root/rust-backend/.cargo/config.toml" "$d/rust-backend/.cargo/config.toml"
  # S-RAW-0d: the arch map (settings.sql_library_files) and the files the self-test copies into its tree from the root
  mkdir -p "$d/ci/arch" "$d/rust-backend/crates/vezha-adapter-postgres/src"
  cp "$root/ci/arch/architecture.toml" "$d/ci/arch/architecture.toml"
  # (S-RAW-0f: migrator.rs too: the self-test pins that the map allows diesel_migrations exactly when the file is in the tree)
  for f in functions.rs catalog.rs tx.rs channels.rs migrator.rs; do cp "$root/rust-backend/crates/vezha-adapter-postgres/src/$f" "$d/rust-backend/crates/vezha-adapter-postgres/src/$f"; done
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
